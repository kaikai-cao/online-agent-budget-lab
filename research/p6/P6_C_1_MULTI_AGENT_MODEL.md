# P6-C-1 — 最小 Multi-Agent 协作授权模型与攻击语义冻结（含 R1/R2/R3/R4/R5 修订）

```text
阶段：P6-C-1-R5 — Reservation State vs External Effect Clarification
Repo：kaikai-cao/online-agent-budget-lab
来源工作仓：D:\Research\recovery\online-agent-budget-lab-p6-a-r2
Parent SHA：252eac31951b056b3541123bbf550af1d05fca3c
Parent 唯一父提交：fa2a5b9e87a36a18f0337ec1a2f6dc49aca900e5
Branch：research/p6-c-1-r5-reservation-state-clarification
Worktree：D:\Research\worktrees\p6-c-1-r5-reservation-state-clarification
历史分支：research/p6-c-1-multi-agent-model-freeze（182d4e32…）、research/p6-c-1-r1-trust-binding-clarification（ae6fc11…）、research/p6-c-1-r2-root-mapping-atomicity（f64651e…）、research/p6-c-1-r3-atomicity-semantics（fa2a5b9…）、research/p6-c-1-r4-dispatch-semantics（252eac3…），均不再改动
类型：DESIGN ONLY · 不改密码学实现 · 不实现攻击 · 不改源码/测试/schema/wire
目标状态：READY_FOR_INDEPENDENT_REVIEW
唯一允许修改文件：本文件（research/p6/P6_C_1_MULTI_AGENT_MODEL.md）
```

> **本阶段定位**：把 P6-C-0 找到的缺口变成一个明确、可实现、可验证的研究模型，并冻结攻击语义。本文只做设计与规格冻结，不进入实现。文中对现有代码的引用是只读核对（证据标签 `VERIFIED`）；本文定义的模型、检查与攻击语义均为设计冻结（证据标签 `DESIGNED`），**不代表已实现、已证明或已测试**。不声称任何 ZK 组合安全、递归证明、聚合证明、跨 Agent 隐私或层级预算性质。

### P6-C-1-R1 修订说明（相对提交 182d4e32…）

P6-C-1 独立审查结论为 `CHANGES_REQUIRED`：Git 提交结构、R_auth 承诺复用方案、双 Child + 两组三证明模型、Manifest 信任模型方向均通过；要求补齐四项安全语义。R1 只修订同一份文档，不扩大第一版研究范围、不改研究路线：

1. **Root Task 可信绑定**（§2.3、§4.4）：冻结 Web `root_task_commitment` 与 R_auth PI[2] 的分层关系、可信关联签名者与判定规则，并明确当前代码**未提供**该绑定（`DESIGNED`/`BLOCKED`，不声称已实现）。
2. **Resource Scope**（§3.3）：给出 PI[12]/PI[16]/trusted RootRecord/策略的精确映射表；将 `resource_scope` 从第一版安全保证中**移除并标为非目标**，不保留"看似受保护、实无检查规则"的字段。
3. **Manifest 防重放**（§4.5）：冻结 nonce 作用域、持久化状态机、一次性消费、合法重试 vs 重放、撤销与 signer key 轮换。
4. **MA-12 原子性**（§8.5）：给出从验签到 Dispatch 的线性化边界与具体事务/锁/版本检查点，并如实声明跨库原子性不声称。

附：统一 PI 索引记法（§口径约定第 3 条）；C1–C11 扩展为 C1–C13 以容纳 R1 新增语义；MA 表检测位置与 C 项逐一对齐。原有双 Agent 模型、六证明结构、MA-09 核心场景、第一版不做递归/聚合/层级预算/串谋可证安全等决策**均未改变**。

### P6-C-1-R2 修订说明（相对提交 ae6fc11…，本轮）

R1 独立审查结论仍为 `CHANGES_REQUIRED`，指出两项核心安全语义未闭环：**(1)** Root Task 可信关联仍依赖签名者主观声明（签名只证明"谁签发"，不证明"签发内容为真"）；**(2)** MA-12 的线性化点跨越多个独立数据库，不能把不同库的 CAS/撤销检查/预算扣减写成一个已存在的 SQLite 原子事务。R2 仅修订同一份文档，不重新盘点全部代码、不改六证明模型、不改任何电路，范围严格限于四项：

1. **Root Mapping**（§4.4）：冻结唯一的 Root Task→R_auth PI[2] 映射权威、其取得 PI[2] 的可信来源、签发者与组合器的核验动作；明确"签名者声明不等于映射为真"。**结论：当前源码无任何可信映射生成/核验机制 → `BLOCKED`，不得称已闭环。**
2. **一次协作的双子操作语义**（§4.5）：明确一个 manifest = 一个 collaboration operation，其下两个 Child 子操作各有独立 `operation_id`+fingerprint；仅当两份授权与两份 reservation 全部提交，operation 才进入完成态。
3. **MA-12 原子性二选一**（§8.5）：在"统一事务域(方案A)"与"prepare/commit + 不可逆副作用边界(方案B)"之间作明确决策，并冻结双 reservation 的 all-or-nothing 语义。
4. **Blocked 诚实标注**：凡现有原语无法支撑所选方案者，一律 `BLOCKED`，不虚构跨库原子能力。

C12/C13 在规格中保留但继续标 `DESIGNED`；新增/未实现能力一律不得写成 `VERIFIED`。其余章节、双 Agent 模型、MA-01~MA-12 范围与第一版决策**不变**。

### P6-C-1-R3 修订说明（相对提交 f64651e…，历史）

R2 独立审查仍为 `CHANGES_REQUIRED`：Root Mapping 责任分离基本通过、双子操作语义与方案 A 判断通过；但 **MA-12 方案 B 的 PREPARE/DECISION/COMMIT 协议不足以支撑其宣称的 all-or-nothing**，且"不声称全局原子性"与"全链提交或整体拒绝"两种语义被混用。R3 只收紧 MA-12，不重新设计模型、不重新盘点源码、不改电路，范围严格限于使**安全保证与协议实际能提供的保证一致**：

1. **P1 state_version 定位**（§8.5）：明确是"预检"还是"持久化占有/条件提交"，不得混用。
2. **P2 撤销 TOCTOU**（§8.5）：明确版本戳/只读快照是否提供原子保护；若 registry 无 fencing/epoch 校验能力，则如实声明无法消除"检查后、DECISION 前撤销"竞争，并收缩保证。
3. **P3/P4 pending reservation**（§8.5）：冻结 pending 状态的隔离/可见性、Lease 撤销语义、A 完成 B 未完成的外部效果阻断、恢复期半完成态的可见性。
4. **DECISION 与恢复**（§8.5）：定义决策记录所在持久化域、参与者准备记录、跨 4+ 域的 operation ID 关联、响应丢失与部分 COMMIT 的恢复规则。
5. **语义三分**（§8.5）：区分数据库中间态、最终授权状态、外部 DISPATCH；明确方案 B 实际提供的是**外部执行原子性 + 最终一致性**，不是数据库状态原子性，写明崩溃/撤销/并发下**不能保证**什么。（**R4 注**：此处"外部执行原子性"声称已被 R4 撤回为 `NOT_CLAIMED`，以 §8.5.1 四分声明为准；本条仅记录 R3 当时的历史决策。）
6. **收缩保证**：凡当前原语无法证明的协议性质（fencing、跨库原子回滚、完整恢复），保留 `BLOCKED`，不写成"已冻结的安全语义"；不实现 2PC、不引入分布式事务框架。

附带规格精度澄清（§4.4，非本轮拒因）：区分 `web_root_task_ref`（稳定引用标识）/`web_root_task_commitment`（Web 侧记录摘要）/`root_task_commit`（R_auth PI[2]），并明确映射权威的查询键与"记录来自可信创建流程"的验证方式。其余章节、六证明模型、MA-01~MA-12 范围**不变**。

### P6-C-1-R4 修订说明（相对提交 fa2a5b9…，历史）

R3 独立审查仍为 `CHANGES_REQUIRED`：Git 结构、三字段命名澄清、P1 条件 CAS、P2 撤销 TOCTOU 的诚实承认均通过；但**核心逻辑问题**是 R3 把"Dispatch 前检查两份 reservation 均已提交"（启动前置门控）直接提升为"两个 Child 外部执行效果不可分割/原子成功"（外部效果原子性）。审查指出：门控通过 → A 外部执行成功 → 崩溃 → B 未执行或后续失败时，A 的不可逆效果无法撤销；一个普通幂等 outbox 也不能自动消除两个外部效果之间的部分成功。R4 只修订同一份文档，不改模型、不改电路、不重新盘点源码，严格限于让**安全声明收缩到协议实际能提供的程度**：

1. **启动前置门控 vs 外部效果原子性分离**（§8.5.1）：明确"门控合取成立才允许发起 Dispatch"只是**启动前置条件**（`DESIGNED`）；**撤销**"无单边外部执行效果/外部执行原子性"声明，改为 `NOT_CLAIMED`：不保证两个独立外部执行效果原子成功。
2. **无协作级共同执行入口**（§8.5.1/§8.5.5）：定点确认源码中不存在协作级共同执行入口、下游 prepare/activate 屏障、fencing token、outbox 或 2PC；`execute_prepared` 是单 operation 入口，`before_dispatch`/`after_dispatch` 仅为 lifecycle hook。因缺少下游原子接受协议，外部效果原子性保证被移除，不虚构。
3. **Lease 检查与 Dispatch 竞争窗口**（§8.5.3/§8.5.2）：明确"门控读取两 Lease active"与"执行入口产生外部效果"之间存在 TOCTOU 窗口，二次读取不构成原子保护；无 fencing 时该项保持 `BLOCKED`，不写成"执行时一定有效"。
4. **条件性最终一致性**（§8.5.4）：把无条件"收敛到二值"改写为**带前提的活性保证**——决策记录未丢失、所有参与者最终可达、准备记录持久且幂等、无未解决的撤销竞争（或 fencing 已实现）、恢复程序最终持续运行；前提不满足时保持 `BLOCKED`/`RECOVERY_PENDING`，**不为得到二值结果而自动提交**。

其余章节、双 Child + 两组三证明模型、六证明结构、MA-01~MA-12 范围、第一版决策**均不变**。R3 说明块作为历史决策记录保留，其"外部执行原子性"表述以本轮 §8.5.1 的收缩声明为准。

### P6-C-1-R5 修订说明（相对提交 252eac3…，本轮）

R4 独立审查结论：Git 结构、撤回外部效果原子性、Lease/Dispatch 竞争窗口、条件性最终一致性、跨章节同步均**通过**；仅剩**两处边界措辞**需澄清，不涉及协议模型、源码或电路。R5 只修订同一份文档的两处文字，严格限于消除"reservation 状态推进"与"外部执行效果"的层级混淆：

1. **§8.5.3「A 完成、B 未完成」**（问题 1）：改为小标题「Reservation 部分提交时的 Dispatch 门控」，明确"完成/未完成"**仅指 reservation/授权状态推进，不指 Child 外部执行结果**；门控通过之后两 Child 的独立外部执行仍可能部分成功，不受本门控消除（指向 §8.5.1）。
2. **§8.5.1「部分消费/部分扣费」**（问题 2）：把"仅在授权状态与扣费记录层面成立"改为更严谨的三层表述——"全链提交或整体拒绝"是**恢复协议在前提满足时的最终授权状态收敛目标**，不代表任意时刻无部分状态；数据库中间态允许暂时部分提交、恢复完成前 `RECOVERY_PENDING` 不放行 Dispatch；不延伸到外部执行效果。

其余章节、协议模型、六证明结构、MA-01~MA-12 范围、全部第一版决策**均不变**；R1–R4 说明块保留为历史记录。

---

## 证据等级与口径约定

| 标签 | 含义 |
| --- | --- |
| `VERIFIED` | 本阶段只读核对了指定文件，陈述的是当前代码中确实存在的字段/约束/检查。 |
| `DESIGNED` | 本阶段冻结的规格；尚未实现、尚未测试。 |
| `NOT_CLAIMED` | 明确不声称的性质（避免把设计误读为已证安全）。 |
| `BLOCKED` | 需要超出本阶段边界才能定案的事项，已记录但不自行扩范围。 |

必须保持分离的口径：

1. **单证明内部绑定**（已由现有 R_auth R1CS 约束）与**跨 Agent 组合关系**（本阶段新增的可信组合层，非 ZK 证明）必须分离，不能笼统称"协作关系由 ZK 保证"。
2. **三证明组合的精确结构**沿用 P6-A-R3 冻结口径：**6 项跨证明公共输入相等检查 + 1 项 R_auth `resource_edge_root_commit` 对 trusted root 的独立锚点比较**；后者不是"第七项跨证明等式"（`VERIFIED`：`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:444-472`）。
3. **PI 索引统一记法（R1）**：本文 `PI[n]` 一律表示 `native.rs::PublicInputs::as_vec()` 的 **0-based 向量索引**（`VERIFIED`：`native.rs:311-356`）；源码/设计文档中的 `logical input m` 等于 `PI[m-1]`。关键对照：`terminal_credential_commitment = PI[1] (0-based, logical input 2)`；`root_task_commit = PI[2] (0-based, logical input 3)`；`parent_agent_commit = PI[6] (0-based, logical input 7)`；`resource_edge_root_commit = PI[12] (0-based, logical input 13)`；`terminal_exec_agent_commit = PI[15] (0-based, logical input 16)`；`terminal_resource_commit = PI[16] (0-based, logical input 17)`。实现时一律以该对照为准，避免 off-by-one。

---

## 1. 研究问题与范围

核心问题：

> 怎样让两个**各自拥有有效授权**的 Agent，只有在它们**确实属于同一个合法协作任务**、且**分别执行被授权的子任务**时，才能通过组合验证？

研究主张边界：

- 主张对象是"**独立授权证明能否共同满足一个更高层的协作授权策略**"，不是"把两份证明拼在一起"，也不是单纯身份认证（`DESIGNED`）。
- 研究问题从单 Agent 授权真实性，提升到：独立授权证明 → 共同任务绑定 → 多主体关系验证 → 组合授权安全 → Runtime 实际执行约束（`DESIGNED`）。
- 主线仍是 Groth16 三证明组合验证 + Multi-Agent 协作授权 + Runtime 攻击实验；本阶段**不转向 IAM，不做 Halo2**。

范围内：最小模型、委托/任务/身份/预算关系、`CollaborationManifest`、六证明组合结构、跨 Agent 检查清单、MA-01~MA-12 攻击语义、Host/ZKP 边界、复用与新增边界，以及 R1 四项安全语义。

范围外（明确 `NOT_CLAIMED` / 非目标，见 §12）：电路修改、递归/聚合证明、任意 N Agent、多跳委托、层级预算、跨 Agent 资源策略、串谋可证安全、生产装配、攻击实现、性能测量、跨库原子性。

---

## 2. 最小 Multi-Agent 协作模型

### 2.1 参与者与关系

```text
Parent Agent P  ──授权──>  Child Agent A  ──执行──>  Subtask A
       │
       └────授权────────>  Child Agent B  ──执行──>  Subtask B

Subtask A ┐
          ├── 同属 Root Task T（相同 root_task_commit，见 §4.4 可信绑定）
Subtask B ┘

Multi-Agent Composition Verifier：验证两条授权关系 + 共同任务 + 参与者集合 + 状态语义
```

| 对象 | 要求 | 标签 |
| --- | --- | --- |
| Parent P | 一个共同的授权主体；两份委托的 `parent_agent_commitment` 相同 | `DESIGNED` |
| Child A | 与 P 不同的独立 Agent 身份（独立 Lease / Execution Grant） | `DESIGNED` |
| Child B | 与 P、A 均不同的独立 Agent 身份 | `DESIGNED` |
| Root Task T | 两个子任务的共同根任务，单一 `root_task_commit`，且须经 §4.4 可信绑定 | `DESIGNED` |
| Subtask A/B | 不同的任务承诺与分配承诺（`subtask_commit`、`assignment_commit` 均不同） | `DESIGNED` |
| Authorization | P 分别授权 A、B 执行各自子任务，两份独立签名凭证 | `DESIGNED` |

第一版固定**两个 Child**，不做任意 N Agent 的通用协议（`DESIGNED`）。

### 2.2 委托模型：保留 ParentDelegation v1 单跳

- P→A 与 P→B 各一份独立签名的 ParentDelegation v1 凭证；两份均使用现有单跳 wire（`VERIFIED`：`src/online_budget/parent_delegation.py:181-218,43`，domain `P2_5_1_PARENT_DELEGATION_V1`）。
- 不要求 A 再委托 B；不修改 `remaining_depth`；不支持委托树或递归证明。
- 现有 v1 已强制 `path_depth=1, max_depth=1, remaining_depth=0, policy_version=1`（`VERIFIED`：`parent_delegation.py:244-251`）。本阶段**刻意不扩张**这些深度语义。

### 2.3 关键设计事实：`root_task_commit` 既不承诺参与者集合，也未被 Runtime 可信绑定

这是 R1 后必须同时明确的两件事：

1. **不承诺参与者集合**：`root_task_commit` 在电路中是**外部 witness 输入**（`VERIFIED`：`native.rs:172,760,822`，测试构造为 `hash_to_fr(..., "root-task-001")`），它只是根任务标签承诺，**没有承诺任何参与者集合**。现有 R_auth 的逐子任务强绑定为（`VERIFIED`：`native.rs:511-547`）：
   - `subtask_commit = Poseidon(root_task_commit, subtask_index, op, target, resource_commit, role_id, arguments_commit, requested_cost)`
   - `assignment_commit = Poseidon(subtask_commit, terminal_credential_commit, terminal_agent_commit, assignment_nonce)` —— 已把 subtask、终端凭证、终端 Agent、nonce 绑定在一起
   - `task_commit = Poseidon(root_task_commit, subtask_commit, assignment_commit, task_nonce)`
2. **未被 Runtime 可信绑定（R1 新增）**：只读核对确认——
   - 生产 `src/online_budget/` 对 `root_task` **零引用**（grep 无匹配）；
   - `RuntimeProofGate.enforce`（`VERIFIED`：`agent_runtime.py:189-291`）绑定的是 `resource_edge_root_id`（`_check_root_id`，`:305-330`）、`vk_set_id`、`PI[1]` terminal_credential、`PI[6]` parent_agent、`PI[15]` terminal_exec_agent、以及 terminal_arguments/requested_cost/resource 四项；**不检查 PI[2] root_task_commit**；
   - `check_root_task_pin`（`VERIFIED`：`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:27-36`）只存在于实验 crate，不在生产装配链；
   - `web/spec/ARCHITECTURE.md:43` 将 Task Submission 与 root task pin 标为 `NOT IMPLEMENTED`；
   - 仓库文档自相矛盾：`web/spec/DATA_MODEL.md:70` 写 `root_task_commitment` "关联 R_auth PI"，但 `web/README.md:49` 明确写这些 Web 摘要"不是 R_auth public input，也不是 Groth16 证明"。R1 以 README 与源码为准：**Web 记录摘要 ≠ R_auth PI**。

结论：`A.PI[2] == B.PI[2] == manifest.root_task_commit` 只能证明三者用了相同的值，**不能自动证明该值就是 Runtime 中真实、可信的同一个 Root Task**。R2 进一步确认（§4.4）：当前仓库**不存在**任何把 Root Task 权威映射到 R_auth PI[2] 的生成/核验机制——生产侧根任务承诺是 Web 记录级 SHA-256 摘要、与 PI[2] 的 Fr witness 无推导关系；实验侧 `check_root_task_pin` 的 trusted 值来自"Verifier's pinned configuration"（外部喂入），测试构造直接写死 `hash_to_fr(..., "root-task-001")`（`VERIFIED`：`native.rs:822`）。因此即便有签名 manifest 同时携带 `web_root_task_ref` 与 `root_task_commit`，也只是签名者**主观声明**二者关联，缺少独立的映射核验依据。补齐方案见 §4.4；在该方案实现前，当前 Root Task 的可信绑定状态为 `BLOCKED` / `NOT_VERIFIED`，**不作肯定声称**。

> 停止条件自查（R2 更新）：映射缺口属于"需新增可信生成/核验机制"，manifest 每条参与者条目仍可落到现有 R_auth 公开输入上（§4.3），但**可信映射本身在当前源码无来源**——按任务包要求保持 `BLOCKED`，不虚构权威。此为设计冻结下的明确委托项，不触发"修改源码才能完成设计"的停止条件；若 C-2 要求声称 Root Task 已可信绑定而未先建立该机制，则判 NO-GO。

---

## 3. 身份、委托、Task、Resource、Budget 关系

### 3.1 身份链

| 环节 | 现有机制（VERIFIED） | 本阶段用途（DESIGNED） |
| --- | --- | --- |
| Agent 身份承诺 | `agents.agent_commitment`（`store.py:21-30`）；`terminal_exec_agent_commit(subject_id)` | 作为 Child A/B 的终端 Agent 承诺，进入 `PI[15] (0-based, logical 16)` |
| Parent 委托凭证 | Ed25519 签名 wire（`parent_delegation.py:531-540`） | P→A、P→B 各一份 |
| Registry 信任 | `verify_parent_delegation_against_registry`（`parent_registry.py:1236-1290`）校验签名、key 时间窗、key/serial 撤销 | 两份凭证的真实性与当前有效性 |
| Runtime 委托预检 | `verify_parent_delegation_runtime`（`parent_delegation_runtime.py:288-424`） | 把凭证身份绑定到 Proof Gate 的可信 PI |
| Proof Gate | `RuntimeProofGate`（`agent_runtime.py:147-291`） | 每份三证明的终端身份/任务绑定；**不检查 PI[2]** |

### 3.2 Task 关系

- 两个子任务共享 `root_task_commit`（R_auth `PI[2] (0-based, logical 3)`），各自独立 `subtask_commit`（`PI[3]`）与 `assignment_commit`（`PI[4]`）（`VERIFIED`：`native.rs:311-356,511-547`）。
- 不允许 A 执行 B 的子任务：`assignment_commit` 含 `terminal_agent_commit`，故 A 的凭证/身份无法打开 B 的 assignment（电路层 `VERIFIED`；组合层再显式核对 PI[3]/PI[4]/PI[15] 对应一致，`DESIGNED`）。
- 不允许不同 Root Task 的子任务拼接：组合层要求 `A.PI[2] == B.PI[2] == manifest.root_task_commit`，并按 §4.4 确认该值的可信来源（`DESIGNED`）。

### 3.3 Resource 关系与精确映射（R1 修订）

每份三证明各自带 trusted Resource Edge Root 锚点比较（`PI[12] (0-based, logical 13)` vs trusted root，`VERIFIED`：`lib.rs:464-472`）。R1 给出每个参与者资源授权字段的精确映射表：

| 字段 | 索引/层级 | 当前检查（`VERIFIED`） | 第一版 Manifest 策略（R1 决定） |
| --- | --- | --- | --- |
| `resource_edge_root_commit` | `PI[12] (0-based, logical 13)` | `ThreeProofVerifier` 与 trusted RootRecord commitment 比较（`lib.rs:464-472`）；`RuntimeProofGate._check_root_id` 校验 bundle 的 `resource_edge_root_id` 等于可信 Runtime Root（`agent_runtime.py:305-330`） | 仍逐证明独立锚定；不由协作策略改变 |
| `terminal_resource_commit` | `PI[16] (0-based, logical 17)` | Proof Gate 与 `terminal_resource_commit(resource_id)` 比较（`agent_runtime.py:222,261-278`） | 仍绑定 Runtime 可信 `resource_id`；不设逐参与者资源清单 |
| trusted RootRecord | 非 PI | pinned registry + 签名验签 + binding consistency + freshness + 抗回滚（`p2_5_1_c1_resource_edge_root_trust`，P6-B-1 `VERIFIED`） | 保持为唯一资源信任根 |
| Manifest `resource_scope` | 非 PI，数据库字段 | **不存在任何检查规则** | **从第一版安全保证中移除，标 NON-GOAL**（见 §12） |

**决定**：第一版**不研究跨 Agent 资源约束**。原 `resource_scope` 字段无对应检查规则，继续保留会造成"看似受保护、实则无检查"的误导，故从 Manifest 结构中移除（§4.1）、从 C1–C13 检查清单中排除（§6）、列为非目标（§12）。若后续要引入跨 Agent 资源策略，必须回到设计冻结：先定义新的检查规则与是否需要新公共输入，再实现；不得以声明字段形式偷渡。

### 3.4 Budget 关系：第一版不扩张

继续使用现有机制（`VERIFIED`：`coordinator.py`/`grants.py`/`adapter.py` 的 `BEGIN IMMEDIATE` reservation 原子扣减、operation 唯一绑定、结算与释放、`LeaseInactive` 撤销检查）：

- 全局预算上限；
- 每 Lease 独立 quota；
- reservation 原子扣减；
- operation 唯一绑定；
- 结算与释放。

第一版研究问题：两个 Agent 各自拥有有效预算时，能否在同一 Root Task 协作范围内正确执行（`DESIGNED`）。**不声称**已实现 Parent 给多个 Child 分配共享额度的层级预算模型。层级预算作为后续扩展，待 P6-C-3 或实验结果证明必要时再决定（`DESIGNED`）。

---

## 4. CollaborationManifest 设计

### 4.1 结构与定位（R1 修订）

`CollaborationManifest` 是待冻结的设计结构，**不是现有实现**（`DESIGNED`，`BLOCKED`：实现属后续阶段）：

```text
CollaborationManifest
├── manifest_id                     // UUID，唯一标识
├── schema_version                  // 固定版本（建议 1）
├── signer_key_id                   // 签名者密钥 ID（pinned trust root，见 §4.2/§4.4）
├── manifest_nonce                  // 防重放；按 (signer_key_id, manifest_nonce) 全局唯一（§4.5）
├── not_before / expires_at         // 协作有效窗口
├── root_task_commit                // R_auth PI[2] (0-based, logical 3)，见 §4.4
├── web_root_task_ref               // 可信 Task 记录中的 root_task_commitment，见 §4.4
├── parent_agent_commit             // R_auth PI[6] (0-based, logical 7)
├── participant_count               // 固定 2（组合器强制）
├── execution_binding               // 每个参与者的 operation_id + request fingerprint（§4.5）
└── participants[]
    ├── child_agent_commit          // R_auth PI[15] (0-based, logical 16)
    ├── subtask_commit              // R_auth PI[3]
    ├── assignment_commit           // R_auth PI[4]
    └── authorization_reference     // delegation_id / parent_delegation_digest
```

**R1 变更**：新增 `signer_key_id`、`web_root_task_ref`、`execution_binding`；**移除** `resource_scope`（§3.3）。manifest 需回答：谁授权（signer + parent_agent_commit）、依据哪个可信 Root Task 记录（web_root_task_ref）、预期的 R_auth 根承诺（root_task_commit）、预期几个 Child、每个 Child 的 operation 绑定、证明是否覆盖完整参与者集合、是否混入未授权 Agent。

### 4.2 可信来源（信任根）——明确职责

**不能仅凭数据库中存在一份 Manifest 就认定其可信**（任务包硬约束）。冻结的信任模型（`DESIGNED`）：

```text
部署侧 pinned 协作授权密钥集（signer_key_id -> 公钥 + 有效期 + 撤销状态）
   │  签名
   ▼
CollaborationManifest  ── 计算 ──> manifest_digest（可信锚点）
   │                                   │
   │ 验签 + 时间窗 + schema + nonce     │ 作为组合验证器的可信参数
   ▼                                   ▼
VerifiedCollaborationManifest   ──> Multi-Agent Composition Verifier
```

- 签名者属于信任根（与 Registry / RootRecord 信任根同类），**不在**被攻击的 Agent 串谋范围内；具体权限与 Root Task 判定见 §4.4。
- pinned 配置按 `signer_key_id` 保存公钥与 `not_before/not_after/revoked_at`（镜像 `parent_registry.py` 的 key 模型，`VERIFIED`）；验签前先确认 key 有效且未撤销。
- `manifest_digest` 是组合验证器的**可信参数**，来自已验签 manifest；它**不是**证明的公开输入（第一版不新增 PI，见 §10）。
- 与现有信任链同构：`Pinned Publisher Registry → RootRecord signature → VerifiedRootRecord → Three-Proof Verifier`（`VERIFIED`，P6-B-1）。协作侧为 `pinned signer key → manifest signature → VerifiedCollaborationManifest → Composition Verifier`。

### 4.3 manifest 承诺与 R_auth 公开输入的绑定

manifest 每条字段落到现有 R_auth 公开输入的精确映射（索引为 `as_vec()` 的 0-based 位置，`VERIFIED`：`native.rs:311-356`；三证明 verifier 也用 0-based，`lib.rs:444-472`）：

| manifest 字段 | 绑定目标（R_auth 公开输入） | 性质 |
| --- | --- | --- |
| `root_task_commit` | `A.PI[2] == B.PI[2] == manifest.root_task_commit`，且按 §4.4 确认可信来源 | 跨 Agent 相等 + 可信来源 |
| `parent_agent_commit` | `A.PI[6] == B.PI[6] == manifest.parent_agent_commit` | 跨 Agent 相等（组合层） |
| `participants[i].child_agent_commit` | 对应证明的 `PI[15] (0-based, logical 16)` | 逐条目对应 |
| `participants[i].subtask_commit` | 对应证明的 `PI[3]` | 逐条目对应 |
| `participants[i].assignment_commit` | 对应证明的 `PI[4]` | 逐条目对应 |
| `authorization_reference` | `delegation_id` / `parent_delegation_digest`，由 `verify_parent_delegation_runtime` 的 context 核对 | Host 委托层 |
| `web_root_task_ref` | 非 PI；与可信 Task 记录比对（§4.4） | Host 信任层 |

**关键诚实点**：manifest 的每条参与者条目都能绑到现有公开输入（`VERIFIED` 支撑），因此不需新增电路公共输入；但"完整集合恰好是这两条"这一性质由**已签名 manifest + 组合器强制 participant_count==2 + 一一对应**给出，属可信层语义，不是某个 R1CS 电路直接约束（`DESIGNED`，`NOT_CLAIMED`：不声称 ZK 证明集合完整性）。

### 4.4 Root Task 可信绑定（R1 新增，核心修订）

审查指出："两份证明中的 root_task_commit 相等"不自动等于"绑定了 Runtime 中真实、可信的同一个 Root Task"。R1 冻结如下规则：

**谁有权签发 Manifest**：只有部署侧 pinned 协作授权密钥集中的签名者可以签发；该签名者必须是**可信 Root Task 记录的管理/签发权威**，不能是 Child Agent 或其委托方，也不能由请求体自证。签名者密钥按 `signer_key_id` 在 pinned 配置中登记公钥、有效期与撤销状态（`DESIGNED`）。

**签发者如何从可信 Task 记录确定 Root Task**：从**可信存储**读取 Task 记录，依据 `web/server.py:1638-1714` 的既有语义——根任务的 `root_task_commitment` 来自 `gateway.config.root_task_commitment`（`server.py:127,422-423,1658`），子任务通过 `parent_task_id` 继承父任务的 `root_task_commitment`（`server.py:1659-1663`），记录写入 `tasks.root_task_commitment`（`store.py:47-64`）。签发者须：① 定位 `parent_task_id` 为空的根记录；② 确认 manifest 的两个子任务沿 `parent_task_id` 链确实归属于该根；③ 将该记录的 `root_task_commitment` 写入 `manifest.web_root_task_ref`。**禁止**从提交的 proof 或请求体取值来生成该字段（`DESIGNED`）。

**字段命名澄清（R3 顺手精度修订，非本轮拒因）**：三个名称指代不同对象，冻结如下，全文以此为准：

| 字段 | 语义 | 类型/层 |
| --- | --- | --- |
| `web_root_task_ref` | Root Task 的**稳定引用标识**（用于定位/查询该 Root Task，非承诺值）；R1/R2 曾将其直接赋为 Web 摘要，命名易混，R3 起明确其为"引用标识" | 标识（引用键） |
| `web_root_task_commitment` | Web 侧对 Root Task 记录的**摘要值** | SHA-256 记录摘要（`VERIFIED`：`server.py:1675`） |
| `root_task_commit` | R_auth 电路公开输入 `PI[2]` | Fr witness（`VERIFIED`：`native.rs:172,314`） |

- **查询键**：映射权威以稳定引用 `web_root_task_ref` 为查询键（不用摘要值查），返回该 Root Task 经可信创建流程持久化的 `(web_root_task_commitment, root_task_commit)` 绑定。
- **可信来源验证**：映射权威只接受来自**可信 Root Task 创建流程**写入的记录——创建流程同时生成 `web_root_task_ref` 与两个承诺并原子持久化；权威核验记录存在且来自该流程（如带流程签名/内部事务日志），拒绝请求方事后注入的绑定（`DESIGNED`；当前无此流程，`BLOCKED`）。

**Web 记录摘要到 R_auth PI[2] 的映射**：二者是**不同层级的承诺**，不存在、也不声称算法上的直接推导：
- Web `root_task_commitment` 是服务端记录级 SHA-256 摘要（域 `P2_5_1_WEB1A_TASK_COMMIT_V1` 等，`VERIFIED`：`server.py:1675`；`web/README.md:49` 明确"不是 R_auth public input，也不是 Groth16 证明"）；
- R_auth `PI[2]`（`root_task_commit`）是 Fr witness（`native.rs:172,314`）。

**R2 核心修订——映射权威与核验闭环（审查第一项）**：审查指出，R1 所冻结的"签名者同时签 `web_root_task_ref` + `root_task_commit`"只能证明**某个签名者认可这两个字段的关联**，不能证明关联本身正确——攻击者可提供合法 Web Root Task 摘要 W 与另一合法 proof 的 PI[2]=R，若签名者无独立核验依据而把 (W,R) 一起签，两个等式仍全部通过。为此冻结如下**三层角色**，缺一不可（`DESIGNED`）：

| 角色 | 定义 | 当前源码状态 |
| --- | --- | --- |
| **唯一映射权威 (mapping authority)** | 部署侧可信组件，负责建立并持久化 `web_root_task_ref ↔ root_task_commit` 的对应关系；它**不是** manifest 签名者本身，也不能由请求体/被攻击 Agent 提供 | `BLOCKED`：仓库无任何此类组件 |
| **PI[2] 的可信生成来源** | `root_task_commit` 必须由可信流程产生：要么由可信任务创建流程生成并持久化（与 `web_root_task_ref` 同源），要么由受信任的证明生成流程从该持久化值读取；禁止由 prove 请求方自由指定后再由签名者追认 | `BLOCKED`：实验中为硬编码 `hash_to_fr(...,"root-task-001")`（`native.rs:822`），Web 摘要是 SHA-256，两者无生成链 |
| **核验者 (组合器 + 签发者)** | 签发 manifest 前、组合验证时，均须向映射权威查询该 `(web_root_task_ref, root_task_commit)` 对是否为其持久化记录，**而不是读取两个字段自行比较或仅验签** | `DESIGNED`；依赖上述两项，未实现 |

冻结判定规则（`DESIGNED`）：
1. 组合验证器须满足 `A.PI[2] == B.PI[2] == manifest.root_task_commit` **且** `manifest.web_root_task_ref == 可信 Task 记录中的 root_task_commitment`（按 §4.4 上段流程读取）**且** `mapping_authority.lookup(web_root_task_ref) == root_task_commit`（权威持久化映射核验）。三者缺一 → REJECT。
2. **信任根只解决"谁签发"，不解决"签发内容是否真实"**：pinned signer key 不能自动使其声明的映射为真；签名者必须提供其已查询映射权威的可信凭证（如权威签发的映射证明），组合器独立复核该凭证，而非采信签名者的字段声明。
3. 若映射权威无法建立、PI[2] 无可信生成来源，或签发者/组合器无法查询权威 → 该项整体 `BLOCKED`，协作验证 fail closed。

**当前状态与边界（R2 明确）**：上述映射权威、可信生成来源、权威核验在当前生产代码中**全部不存在**（`BLOCKED`/`NOT_VERIFIED`）——生产无 root_task 引用、Gate 不检查 PI[2]、`check_root_task_pin` 仅在实验 crate 且其 trusted 值来自外部 pinned configuration、`ARCHITECTURE.md:43` 标 `NOT IMPLEMENTED`。因此 **不能声称当前 Root Task 已获得 Runtime 可信绑定**；签名 manifest 的字段相等不等于映射闭环。这三项是 C-2/C-3 的硬前置，未建立前 MA-05(f)/MA-09(f) 一律 fail closed，且 C-2 **不得**把 Root Task 可信关联列为已实现。

### 4.5 Manifest 防重放与状态语义（R1 新增）

冻结一个简单持久化状态机（`DESIGNED`；实现属 C-2/C-3，本阶段不建表）：

```text
                 验签+时间窗通过
                       │
                       ▼
                  UNCONSUMED ──── 撤销/过期/key 撤销 ────> REVOKED
                       │
        组合 ACCEPT + operation 绑定
                       ▼
                    INTENT（记录 operation_id[] 与 request fingerprint）
                       │
        [D] prepare/commit 决策点：各域 PREPARE 成功后写 COMMITTED，
            再幂等推进 manifest→CONSUMED 与两份 reservation→CONSUMED（§8.5 R2）
                       ▼
                    CONSUMED
                       │
        相同 operation_id + 相同 fingerprint 重试 ──> 幂等返回既有决策（不重复消费）
        不同 operation_id 或不同 fingerprint 再次提交 ──> REPLAY → REJECT
```

冻结规则：

1. **nonce 作用域**：按 `(signer_key_id, manifest_nonce)` 全局唯一（不是仅在 root task 内唯一），并由持久化记录强制该唯一性；`manifest_digest` 亦唯一。理由：签名者在信任根内可为其签发的任意 manifest 保证唯一；持久层兜底防止签名器缺陷导致的复用（`DESIGNED`）。
2. **持久化**：新增 `collaboration_manifest_states` 状态记录（字段：`manifest_digest`、`signer_key_id`、`manifest_nonce`、`root_task_commit`、`web_root_task_ref`、`operation_ids[]`、`request_fingerprints[]`、`state`、`state_version`、`consumed_at`、`revoked_at`），带 `(signer_key_id, manifest_nonce)` 唯一约束。复用现有幂等原语：`idempotency_records` 主键 `(actor, operation, idempotency_key)`（`VERIFIED`：`store.py:80-92`）与 `authorization_attempts.operation_id UNIQUE` / `state_version`（`VERIFIED`：`store.py:169-180,782-805`）。
3. **一次性消费**：第一版每份 manifest 只允许**一次**协作执行；prepare/commit 决策点 D 在各域 PREPARE 成功后写 COMMITTED，再幂等推进 `INTENT → CONSUMED` 与两份 reservation 终态（§8.5 R2 方案 B；跨库不保证单事务原子，协调器当前 `BLOCKED`）。
4. **合法重试 vs 重放**：相同 `(manifest_digest, 协作级 operation_id, 两子操作 fingerprint)` 的重试视为幂等重试，返回既有决策且不重复消费/扣费；任一不一致判为重放并 REJECT（`DESIGNED`）。
5. **撤销与 key 轮换**：manifest 级撤销按 `manifest_digest` 记录 `revoked_at`；signer key 轮换只能在 pinned 配置中显式新增/替换 `signer_key_id`，旧 key 撤销后新 manifest 一律拒绝；已消费的决策保留可审计记录但不可再次执行。撤销状态在组合阶段与 prepare 阶段各检查一次（`DESIGNED`，见 §8.5）。

**R2 新增——一次协作与两个 Child 子操作的状态语义**（次级问题）：冻结如下嵌套关系（`DESIGNED`）：

```text
CollaborationManifest (manifest_digest, nonce)  ── 一次性消费，对应唯一 collaboration operation
   └── collaboration_operation_id               ── 协作级 operation（manifest 消费的绑定对象）
         ├── child_A_operation_id + fingerprint_A   ── Child A 子操作（对应 delegation_A / reservation_A）
         └── child_B_operation_id + fingerprint_B   ── Child B 子操作（对应 delegation_B / reservation_B）
```

- 一个 manifest 对应**一个** collaboration operation；该 operation 下含 A、B **两个**子操作，各有独立 `operation_id` 与 request fingerprint，分别绑定各自的 delegation 与 reservation（`DESIGNED`）。
- manifest 的"一次性消费"针对**协作级 operation**：仅当**两份** delegation 与**两份** reservation 全部提交成功，collaboration operation 才进入 `CONSUMED/完成`；若出现"A 已消费、B 未消费"的中间态，必须整体回滚到可重试态或 fail closed，**禁止**把半成品记为完成（`DESIGNED`；此 all-or-nothing 的可实现性依赖 §8.5 的事务决策，当前 `BLOCKED`）。
- 幂等重试按协作级 `operation_id` + 两个子操作 fingerprint 联合判定：三者全部一致才返回既有决策；任一不一致判为重放（`DESIGNED`）。

> 停止条件自查（R2）：nonce 作用域、持久化、撤销规则、双子操作消费语义均已明确；不引入新协议。双子操作 all-or-nothing 的**实现**依赖 §8.5 事务决策并标 `BLOCKED`，但规格本身可冻结，**不触发停止条件**。

---

## 5. 六证明组合验证结构

### 5.1 单 Child 内部验证（沿用 P6-B，不改）

每个 Child 的 (O2, R_auth, B318) 三证明独立通过现有 `ThreeProofVerifier`（`VERIFIED`：`lib.rs:357-366,436-472`）：

- `O2.PI[1] == R_auth.PI[7]`（request_commit）
- `O2.PI[2] == R_auth.PI[8]`（policy_version）
- `O2.PI[3] == R_auth.PI[9]`（op_digest）
- `R_auth.PI[10] == B318.PI[0]`（allocation_state_commit）
- `R_auth.PI[7] == B318.PI[1]`（o2_request_commit）
- `R_auth.PI[11] == B318.PI[2]`（o2_edge_binding_commit）
- `R_auth.PI[12] == trusted resource_edge_root_commit`（**独立锚点比较**，非跨证明等式）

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
        MK[pinned signer key] --> MV[验签 manifest]
        MF[CollaborationManifest] --> MV
        TR[可信 Task 记录] --> |web_root_task_ref 比对| MV
        MAUTH[唯一映射权威 mapping authority] --> |lookup web_root_task_ref = root_task_commit| MV
        MV --> VMD[VerifiedCollaborationManifest + manifest_digest]
    end
    V3A -->|A 通过 + A 的 R_auth PI| COMP[Multi-Agent Composition Verifier]
    V3B -->|B 通过 + B 的 R_auth PI| COMP
    VMD -->|可信参数| COMP
    COMP -->|C1–C13 全部通过| PREP[PREPARE: 各域可回滚准备 P1-P4]
    PREP -->|全部 PREPARE 成功| D[决策记录 COMMITTED]
    D -->|DISPATCH 启动前置门控合取成立| OK[ACCEPT: 允许发起两 Child Dispatch]
    COMP -->|任一失败 fail closed| REJ[REJECT]
    PREP -->|任一 PREPARE 失败| AB[决策 ABORTED: 补偿回滚 pending/INTENT]
    AB --> REJ
    D -.->|崩溃恢复: 满足 §8.5.4 前提才收敛| REC[恢复程序]
    REC -.->|前提不满足=RECOVERY_PENDING| PEND[保持 BLOCKED/RECOVERY_PENDING]
    REC -.->|合取成立才放行| OK
    OK -.->|R4: 门控≠效果原子性| NA[NOT_CLAIMED: 单边外部效果可能发生]
```

> 注（R2；R4 补充）：映射权威 `MAUTH` 与决策点 `D` 对应的组件在当前生产源码中**均不存在**（`BLOCKED`）；上图是冻结的目标模型，不是现有装配。`OK` 仅表示"允许发起 Dispatch"的启动前置门控，R4 **不声称**两个 Child 外部执行效果原子成功（`NOT_CLAIMED`，见 §8.5.1）。

组合验证器的输入是：**两份已独立通过的三证明的公开输入** + **已验签的 `VerifiedCollaborationManifest`** + **可信 Task 记录比对结果**。它不重新做 Groth16 verify（由各自的 `ThreeProofVerifier` 完成），只做跨 Agent 关系与状态核对（`DESIGNED`）。

### 5.3 委托真实性并行校验

每份三证明进入组合器前，对应任务须通过 `verify_parent_delegation_runtime`（`VERIFIED`：`parent_delegation_runtime.py:288-424`）得到 `VerifiedParentDelegationContext`，提供可信 parent/child commitment 与终端凭证承诺，供 Proof Gate 核对 `PI[1] (0-based, logical 2)` terminal_credential、`PI[6] (0-based, logical 7)` parent_agent、`PI[15] (0-based, logical 16)` terminal_exec_agent（`VERIFIED`：`agent_runtime.py:221-259`）。组合层再核对两条委托的 parent commitment 相同、child 不同（`DESIGNED`）。

---

## 6. 跨 Agent 关系检查清单（R1 扩展为 C1–C13）

以下全部为 `DESIGNED`，由 Multi-Agent Composition Verifier / 状态边界执行；标 `[ZK]` 表示该项在**单证明内**已由 R_auth R1CS 约束支撑（`VERIFIED`），组合层做的是跨两份证明的核对。

| # | 检查项 | 要求 | 执行位置 |
| --- | --- | --- | --- |
| C1 | Parent 身份 | `A.PI[6] == B.PI[6] == manifest.parent_agent_commit` | 组合层（可信） |
| C2 | Root Task 相等 | `A.PI[2] == B.PI[2] == manifest.root_task_commit` | 组合层（可信）；PI[2] 单证明内 [ZK] 存在 |
| C3 | Child 身份不同 | `A.PI[15] != B.PI[15]`，且均 != `PI[6]` | 组合层（可信）；PI[15] 单证明内 [ZK] 存在 |
| C4 | Subtask 不同 | `A.PI[3] != B.PI[3]` | 组合层（可信）；PI[3] 单证明内 [ZK] 存在 |
| C5 | Assignment 不同 | `A.PI[4] != B.PI[4]` | 组合层（可信）；PI[4] 单证明内 [ZK] 存在 |
| C6 | Agent-Task 绑定 | assignment_commit 含对应 terminal_agent [ZK]；核对 PI[3]/PI[4]/PI[15] 与 manifest 条目一一对应 | 电路 [ZK] + 组合层 |
| C7 | 请求绑定 | 每份三证明内部 6 项相等 + trusted root 锚点通过 | 各 ThreeProofVerifier（`VERIFIED`） |
| C8 | 授权完整性 | 两份 ParentDelegation v1 由 registry 验签、未撤销、时间有效；authorization_reference 匹配 | Host 委托层（`VERIFIED`）+ 组合层 |
| C9 | 完整参与者集合 | `participant_count == 2`；manifest participants 与两份凭证/两份证明一一对应，无多余/缺失 | 组合层（可信） |
| C10 | 委托父相同子不同 | 两条委托 parent_agent_commitment 相同、child_agent_commitment 不同 | 组合层（可信） |
| C11 | manifest 有效性 | pinned signer key 验签通过、schema/时间窗有效、manifest_digest 匹配、state != REVOKED | 组合层（可信） |
| **C12** | **Root Task 可信来源（R1；R2 收紧）** | signer 为 pinned 权威；`manifest.web_root_task_ref` 等于可信 Task 记录的 `root_task_commitment`；**且** `mapping_authority.lookup(web_root_task_ref) == root_task_commit`（权威持久化映射核验，非签名字段比较）；两子任务归属该根 | 组合层 + 可信 Task 存储 + 映射权威（§4.4，`DESIGNED`；映射权威当前 `BLOCKED`） |
| **C13** | **重放与状态新鲜度（R1；R2 收紧，R3 语义修正，R4 保证收缩）** | `(signer_key_id, manifest_nonce)` 未消费；协作级 operation_id + 两子操作 fingerprint 匹配；DISPATCH **启动前置门控**合取成立（决策 COMMITTED ∧ 两 reservation CONSUMED ∧ 两 Lease active，§8.5.3）；manifest/delegation 撤销须经 fencing 二次校验。注意：门控只保证"不提前发起 Dispatch"，**不保证**两 Child 外部效果原子成功（§8.5.1，`NOT_CLAIMED`）；最终一致性仅在 §8.5.4 前提满足时成立 | 组合层 + DISPATCH 门控 + 决策记录（§4.5/§8.5，`DESIGNED`；跨库协调器、fencing、共同执行入口当前 `BLOCKED`） |

> 关键决策：**不能只检查两份证明都有效就认定协作关系有效**。A、B 各自证明有效但 B 属另一个 Root Task，或 A/B 的 assignment 被互换，或 root_task_commit 值相同却无可信来源，组合验证必须拒绝（由 C2/C4/C5/C6/C9/C12 覆盖）。C12/C13 是规格检查项，当前均为 `DESIGNED`，其所依赖的映射权威与跨库协调器尚不存在（`BLOCKED`），**不得当作现有安全能力**。

---

## 7. MA-01 ~ MA-12 攻击模型

约定：攻击者可控制自己持有的 wire、proof、公开输入呈现与数据库写权限，**但不在信任根内**（不能伪造 pinned signer key / registry key / trusted RootRecord 签名，对齐 P2.5 威胁模型）。"检测位置"指 fail closed 发生处；检测原语多为 `VERIFIED`，但组合判定与状态语义为 `DESIGNED`。

| ID | 场景 | 攻击者能力与前提 | 攻击输入 | 拒绝原因 / 检测位置 | 测试方法 | 第一版 |
| --- | --- | --- | --- | --- | --- | --- |
| MA-01 | A 使用 B 的身份或授权 | 持 A 凭证，冒充 B 的 child 身份 | B 的 `child_agent_commitment`/终端身份 + A 的证明 | 委托 child 身份与 Runtime subject 承诺不一致；`CHILD_MISMATCH` / `PI[15]` 不符 → Host 委托层 + Proof Gate（`VERIFIED` 原语 + C3/C6 `DESIGNED`） | 用 B 身份提交 A 凭证，断言拒绝 | 纳入 |
| MA-02 | Parent/Child 身份替换 | 篡改委托 envelope 中 parent/child commitment | 替换后的 ParentDelegation wire | registry 验签失败或 `PARENT_COMMITMENT_MISMATCH`/`CHILD_COMMITMENT_MISMATCH` → `parent_delegation_runtime`（`VERIFIED`）+ C1/C10 | 重签/篡改 wire，断言拒绝 | 纳入 |
| MA-03 | Child 执行超出自身 Scope 的任务 | 合法凭证，任务 op/target/resource 越界 | Scope 外 Task 字段 | `_check_scope` / `SCOPE_VIOLATION` → Host 委托层（`VERIFIED`：`parent_delegation_runtime.py:272-285`） | 构造 Scope 外任务，断言拒绝 | 纳入 |
| MA-04 | A/B 的 Subtask 互换 | 两份合法证明，互换 subtask/assignment 归属 | A 的 PI[3]/PI[4] 配 B 的 PI[15] | assignment_commit 含 terminal_agent [ZK]；C6 一一对应失败 → 组合层 + 单证明 R_auth | 互换两份 assignment，断言拒绝 | 纳入（核心） |
| MA-05 | 混入另一 Root Task 的资源证明 | 持有另一个 root task 的合法三证明，或伪造 root_task_commit 来源 | B' 的 `PI[2] != A.PI[2]`；或值相等但 `web_root_task_ref` 不属可信记录 | C2 相等检查失败，或 C12 可信来源检查失败 → 组合层 + §4.4 | 跨 root task 拼两份证明；再用"值相等但无可信来源"的 manifest，均断言拒绝 | 纳入（核心，R1 加强） |
| MA-06 | 多 Agent 预算超各自或全局上限 | 两个有效 Lease，累计超 quota/全局上限 | 超额 cost_cap / 并发 reservation | 现有单库 reservation 原子扣减、cost_cap 检查 → Budget 层（`VERIFIED`）+ prepare 阶段双 Lease 复检（`DESIGNED`） | 叠加两份超上限执行，断言拒绝 | 纳入 |
| MA-07 | 重放已消费操作或重复扣费 | 重放同一 operation / delegation serial / manifest | 已用 operation_id / serial / 已消费 manifest_nonce | operation 唯一绑定 + serial 撤销 + idempotency（`VERIFIED`）+ C13 一次性消费（`DESIGNED`） | 重复提交已消费 operation 与 manifest，断言拒绝；再做幂等重试断言不重复扣费 | 纳入（R1 加强） |
| MA-08 | 未授权参与者混入协作集合或替换分支 | 增加第三个 Child C 或替换 participants 条目 | manifest 中出现未授权条目 / participant_count>2 | manifest 验签失败（签名者不在信任根）或 C9 集合检查失败 → 组合层 | 伪造/篡改 manifest，断言拒绝 | 纳入 |
| MA-09 | A/B 各自证明有效但组合关系不一致 | 两份**各自完全合法**的三证明，但 parent/root/subtask/assignment 跨证明不一致 | 合法 A + 合法 B，但 `A.PI[2]!=B.PI[2]` 或 parent 不同或 child 相同 | C1/C2/C3/C4/C5/C9 跨 Agent 检查失败 → 组合层 | 构造两组独立合法证明但不同 root/父/相同 child，断言拒绝 | 纳入（**第一版核心场景**） |
| MA-10 | 两个 Agent 串谋绕过任务分配 | A、B 合谋交换凭证/证明以绕过分配 | 合谋构造的一致性 wire | 信任根不参与串通；合谋只能重排**已各自合法**的证明，无法伪造 manifest 签名或 C6 绑定；能同时满足全部检查的组合在策略上视为合法协作 → 组合层 + 信任根 | 记录为对抗基线；第一版不做可证安全声明 | 暂缓（第二版研究） |
| MA-11 | Parent/Child 撤销后继续执行 | 已撤销的 key/serial/Lease | 撤销后的 delegation 或 lease | `PARENT_KEY_REVOKED`/serial revocation（`parent_registry.py:1284-1290`）、`LeaseInactive`（`coordinator.py:569`）→ 委托层 + Budget 层（`VERIFIED`）；组合后、DECISION 前撤销由 prepare 阶段捕获（C13，`DESIGNED`） | 撤销后提交；以及组合成功后、DECISION 前撤销，均断言拒绝 | 纳入（R1 加强） |
| MA-12 | 多 Agent 并发改变授权状态 | 并发撤销/更新委托与 manifest | 并发状态变更下的 execute | DISPATCH 启动前置门控 + 决策记录（§8.5）：仅保证**门控成立前不发起 Dispatch** + **条件性最终一致性**（§8.5.4 前提满足时）；**不保证**两 Child 外部效果原子成功（`NOT_CLAIMED`，R4）；单库 CAS `VERIFIED`、跨库协调/fencing/共同执行入口 `DESIGNED`/`BLOCKED` | 并发变更 + 注入 PREPARE/DECISION/COMMIT 各阶段崩溃，断言门控未满足不 Dispatch、前提满足时收敛二值、无重复扣费；并显式记录"A 执行 B 未执行"单边外部效果不被消除（诚实基线） | 纳入（规格冻结；外部效果原子性 `NOT_CLAIMED`，跨库/fencing/共同执行入口 `BLOCKED`，实现前 NO-GO） |

**MA-09 详细展开**（第一版核心研究场景）：

```text
前提：A、B 各自拥有有效 ParentDelegation v1 凭证、有效三证明、有效 Lease，
      且 manifest 通过 §4.4 的 root task 可信来源检查。
攻击者目标：让两份"各自合法"的证明通过组合验证，但二者不属于同一协作策略。
攻击变体：
  (a) A.PI[2] != B.PI[2]              → C2 拒绝（不同 Root Task）
  (b) A.PI[6] != B.PI[6]              → C1 拒绝（不同 Parent）
  (c) A.PI[15] == B.PI[15]            → C3 拒绝（同一 Child 冒充两个参与者）
  (d) A.PI[3] == B.PI[3]              → C4 拒绝（Subtask 未分离）
  (e) 组合与 manifest 条目不对号       → C6/C9 拒绝
  (f) PI[2] 相等但 web_root_task_ref 不属可信记录 → C12 拒绝（R1 新增）
判定：任一变体 fail closed 即通过测试；只有当 A、B 与 manifest 完全一一对应
      且 Root Task 来源可信时才 ACCEPT。
诚实边界：本场景由"已验证 proof 的公开输入 + 已签名 manifest + 可信组合器 +
         可信 Task 记录"判定，不是 ZK 直接证明跨 Agent 关系（NOT_CLAIMED）。
```

---

## 8. Host 与 ZKP 的安全职责边界

### 8.1 分层职责表

| 检查 | 可信执行位置 | 是否进入证明公开输入/电路 | 说明 |
| --- | --- | --- | --- |
| O2/R_auth/B318 各自关系与跨证明 6 项相等 | Rust `ThreeProofVerifier`（内置 VK） | 是（现有 PI） | 密码学验证，`VERIFIED` |
| R_auth resource root 锚点 | `check_resource_edge_root_commit` + trusted RootRecord 链 | `PI[12]` 已在 | 独立锚点，非跨证明等式 |
| 单 Agent 身份/任务/分配绑定 | R_auth R1CS（assignment_commit 含 agent） | 是（PI[2,3,4,6,15] 已在） | `[ZK]` `VERIFIED` |
| ParentDelegation 真实性/撤销/时间 | Host 委托层（registry + revocation） | 否（Host 信任层） | `VERIFIED` |
| Runtime Proof Gate 终端绑定 | Host（可信后端重算） | 比对现有 PI[1,6,15,16] | `VERIFIED`；**不检查 PI[2]** |
| manifest 验签/signer key/时间窗/nonce | Host（pinned signer key） | 否（可信参数 manifest_digest） | `DESIGNED` |
| Root Task 可信来源（web_root_task_ref） | Host + 可信 Task 存储 | 否 | `DESIGNED`/`BLOCKED`，§4.4 |
| 跨 Agent 相等/不等/集合检查 | 组合验证器（可信 Host 代码） | **否**（第一版不新增 PI） | `DESIGNED`，见 §8.2 |
| 状态机/一次性消费/线性化 | 状态存储 + Coordinator 事务 | 否 | `DESIGNED`，见 §4.5/§8.5 |
| 预算原子扣减/撤销 | Budget/Coordinator（可信） | 否 | `VERIFIED` |

### 8.2 关键诚实边界

1. 第一版的**跨 Agent 组合关系是"可信 Host 层 + 已验证 proof 的公开输入 + 已签名 manifest + 可信 Task 记录"的判定**，不是递归/聚合 ZK 证明，也不是"电路直接证明协作关系"（`NOT_CLAIMED`）。
2. 安全保证依赖：①三份 proof 的 Groth16 验证；②manifest 签名者与 Registry/RootRecord 信任根诚实；③组合器代码正确且 fail closed；④§4.4 的 Task 记录可信读取可用。任一缺失即不成立；**不把全部保证交给一个无明确可信边界的 Host 函数**。
3. 单证明内的身份/任务绑定确有 R1CS 支撑（`VERIFIED`），所以 A 不能用 B 的 assignment（MA-01/04 有电路层 backing），但"集合恰好是 {A,B}"与"Root Task 来源可信"只能由已签名 manifest + 可信记录提供（`NOT_CLAIMED`：不是 ZK 性质）。
4. 若未来要求"跨 Agent 关系也由 ZK 证明"，需要递归/聚合或新增承诺并修改电路——明确超出第一版（§12、`BLOCKED`）。
5. `root_task_commit` 的可信绑定当前在生产代码缺失（§2.3/§4.4）；在落地前，本模型**不声称** Root Task 已被 Runtime 可信绑定。

### 8.3 fail-closed 原则

任一检查失败（验签、时间窗、集合不等、委托撤销、预算冲突、状态不确定、nonce 已消费、root task 来源不可信）一律 REJECT，不返回部分成功，不回退到"仅凭两份证明有效即通过"。

### 8.4 实现期 NO-GO 触发条件（供 C-2 遵守）

- 跳过 manifest 验签而直接信任数据库 manifest 行 → NO-GO。
- 组合器接受 bundle 自带的 VK 或 trusted root → NO-GO（沿用 `ThreeProofBundle` 不带 VK 边界）。
- 把 C1~C13 中任何一项降级为"两份证明有效即视为通过" → NO-GO。
- 用请求体/proof 中的值生成 `web_root_task_ref`，或**仅凭 pinned signer 声明就认定 Root Task 映射成立、未查询映射权威**（§4.4）→ NO-GO。
- 未持久化 `(signer_key_id, manifest_nonce)` 唯一性即声称防重放（§4.5）→ NO-GO。
- 在 DISPATCH 门控合取条件（决策 COMMITTED ∧ 两 reservation CONSUMED ∧ 两 Lease active）不成立时 Dispatch、只提交单份 reservation 就放行、**在没有 fencing 时声称已消除撤销 TOCTOU 或 Lease/Dispatch 竞争**、**在没有协调器与恢复协议时声称跨库原子性/数据库状态原子性**、**把门控通过表述为"无单边外部效果"/外部效果原子性**、或**在 §8.5.4 前提不满足时断言收敛到二值** → NO-GO（§8.5 R4）。

### 8.5 线性化边界与原子性语义（R1 新增，R2 决策，R3 语义收紧，R4 外部效果保证撤回，MA-12 修定）

审查指出：R1 把跨 3+ 事务域的状态塞进单个 `BEGIN IMMEDIATE`；R2 改为方案 B（prepare/commit）并标 `BLOCKED`，但**仍未闭环**；R3 收紧 PREPARE/DECISION/恢复语义，却把"Dispatch 前置门控"提升为"外部执行原子性"。R4 撤回该外部效果保证（§8.5.1），把最终一致性改为条件性（§8.5.4），并明确 Lease/Dispatch 竞争窗口（§8.5.3）。

**源码核实的真实存储边界（`VERIFIED`，R2/R3 只读核对）**：

| 状态 | 实际存储域 | 证据 |
| --- | --- | --- |
| manifest 状态 / nonce | 计划新增；设计位于 Web DB | §4.5（尚未实现） |
| `authorization_attempts.state_version` CAS | Web Store DB（`WebStore(config.db_path)`） | `web/server.py:425`；`store.py:782-805` |
| ParentDelegation key/serial 撤销 | Parent Registry 信任存储（独立 `revocations.sqlite3`） | `parent_registry.py:121,1284-1290`；R3 再核对无 epoch/fencing 字段 |
| Lease / reservation / Lease 撤销 | Coordinator DB，且**按 Agent 分库**：`executor-{agent_id}.sqlite3` | `web/runtime_execution.py:483`；`coordinator.py:109-110,148-191,224-245,527,1055-1061` |

A、B 的 reservation 位于两个不同 DB，物理上无法落入同一 SQLite 事务；R1 单事务线性化点不可实现。方案 A（统一事务域）需重构存储并引入跨库协调器，超出边界 → **`BLOCKED`，不采用**。**保留方案 B，但按下节收紧其实际保证。**

#### 8.5.1 语义四分：方案 B 究竟保证什么（R3 语义三分 → R4 核心收缩）

R2 混用了"全局原子性"与"全链提交或整体拒绝"；R3 区分三概念并把"外部执行原子性"列为**提供**；R4 独立审查指出这一步论证不成立——**"Dispatch 前检查两份 reservation 都已提交"只是启动前置条件，不等于"两个 Child 的外部执行效果不可分割"**。R4 因此拆为四概念，并**只保留可实现的两项**（加一项条件性）：

| 概念 | 定义 | 方案 B 是否提供 |
| --- | --- | --- |
| **数据库状态原子性** | 所有受影响的 DB 在任意观察时刻都不存在部分提交 | **不提供（`NOT_CLAIMED`）**：跨库无原子提交，物理上做不到 |
| **DISPATCH 启动前置门控** | 在"决策 COMMITTED ∧ 两 reservation CONSUMED ∧ 两 Lease active"合取成立**之前，不发起任何 Child Dispatch** | **提供（`DESIGNED`，实现 `BLOCKED`）**：由唯一门控点实现；这是**启动前置条件**，不是效果原子性 |
| **外部效果原子性**（双 Child 外部执行不可分割 / 无单边外部效果） | 两个 Child 的独立外部执行效果**原子成功**：不允许"A 已产生不可逆效果、B 未产生或失败"的单边结果 | **不提供（`NOT_CLAIMED`）**：见下方论证；R3 此处标"提供"已被 R4 撤回 |
| **最终一致性** | 崩溃/中断后经恢复收敛到单一终态（COMMITTED 或 ABORTED） | **条件性提供（`DESIGNED`，带 §8.5.4 前提；实现 `BLOCKED`）**：不是无条件保证 |

**为什么外部效果原子性不成立（R4 核心）**：设决策已 COMMITTED、两 reservation 均 CONSUMED、两 Lease active、门控通过；随后 Child A 的外部执行成功，**进程崩溃**，Child B 尚未执行或恢复时失败 / 下游长期不可用。此时 A 的不可逆外部效果已经发生，B 没有效果。即使恢复程序重试，也**无法保证 A 的外部效果可撤销**。这与门控是否通过无关——门控只判断"是否可以开始 Dispatch"，不控制"已经开始的两个外部效果是否共同提交"。

- **源码定点核实（`VERIFIED`，R4）**：当前生产**不存在协作级共同执行入口**，也不存在下游 prepare/activate 屏障、fencing token、outbox 或 2PC。执行入口 `execute_prepared(prepared: PreparedTask)`（`web/runtime_execution.py:585`）与 `agent_runtime.run_tool_call`（`agent_runtime.py:524`）都是**单 operation 单点**入口，`before_dispatch`/`after_dispatch` 仅为 lifecycle hook（`agent_runtime.py:521-531`），不构成跨两个 Child 的原子屏障。代码库全文无 `joint_exec`/`activate_barrier`/`2pc`/`outbox`/`fencing` 等原语。
- **结论**：因缺少"协作级原子接受语义"或"下游 prepare/activate 协议"，**外部效果原子性第一版不提供**（`NOT_CLAIMED`）。若要恢复该保证，须新增共同执行入口或下游屏障并证明无单边外部效果——超出第一版范围（`BLOCKED`，见 §12）。

**收缩后的准确声明（R4；R5 措辞澄清）**：方案 B 保证的是 **①DISPATCH 启动前置门控**（门控条件满足前不发起任何 Dispatch）+ **②条件性最终一致性**（§8.5.4）；**不保证**数据库状态原子性，**不保证**两个外部执行效果的原子成功，也不把"门控通过"表述为"无单边外部效果"。R5 澄清"全链提交或整体拒绝、不产生部分消费/部分扣费"的准确含义：它描述的是**恢复协议在 §8.5.4 前提满足时的最终授权状态收敛目标**，**不代表任意时刻都不存在部分 reservation/扣费记录**——跨库中间态**允许暂时部分提交**（COMMITTED 后可能只推进了部分域，恢复程序继续推进剩余域），恢复完成前保持 `RECOVERY_PENDING`、不放行 Dispatch。该表述**不延伸到外部执行效果**（两 Child 外部执行仍可能部分成功，`NOT_CLAIMED`）。三个层次彻底分开：**数据库中间态**允许暂时部分提交；**最终授权状态**在前提满足时条件性收敛；**外部执行效果**不保证双 Child 原子成功。不得据此声称"跨库原子"、任意时刻无部分状态、外部效果原子性或被当作 2PC。

#### 8.5.2 PREPARE 各域语义收紧（回应审查 A/B）

R2 把 P1/P2 写成"预检/只读快照 + 版本戳"，这不构成原子保护。R3 逐项明确定位：

| 域 | R2 写法 | R3 精确定位 | 保证与缺口 |
| --- | --- | --- | --- |
| **P1** Web DB | `state_version` CAS 预检 | **持久化条件提交**：`authorization_attempts` 状态以 `state_version` 条件更新（`store.py:782-805` 的 `WHERE state_version=?`）原子地由 `UNCONSUMED→INTENT`；该 CAS 是单库内真实的条件写，**不是可失效的只读预检** | 单库内可防并发重复消费（`VERIFIED` 原语，`DESIGNED` 组合用法）；但不能跨库 |
| **P2** Registry | 只读快照 + 版本戳撤销预检 | **仅形式检查，不构成原子保护**（`DESIGNED`，能力 `BLOCKED`） | 见下方 TOCTOU 说明；不声称防止检查后撤销 |
| **P3/P4** Coordinator | pending reservation + Lease active 复检 | **可补偿的本地占位**（见 §8.5.3） | pending 为内部态，外部不可见 |

**P2 撤销 TOCTOU（必须诚实）**：Registry 当前是**签名后的静态信任快照** + 独立 `revocations.sqlite3`，**无 epoch/fencing token、无跨库 CAS**（`VERIFIED`：`parent_registry.py` 全文无版本/fencing 字段）。因此"P2 只读检查 → 后续 DECISION"之间**存在真实 TOCTOU 窗口**：若撤销在 P2 检查后、DISPATCH 前提交，P2 的快照无法感知。R3 **不声称** R2 的"撤销在 DECISION 前可见 → PREPARE 失败 → ABORT"在 Registry 层有原子保证。可行但当前未实现的方向（`DESIGNED`/`BLOCKED`）：引入单调 epoch/fencing token，在 DISPATCH 门控点二次校验 delegation 与 Lease 未撤销；**在该机制落地前，MA-12 的并发撤销子场景保持 `BLOCKED`/NO-GO**，不得声称已防 TOCTOU。

#### 8.5.3 pending reservation 与中间态可见性（回应审查 C）

- **隔离与可见性**：`pending`  reservation 是**内部占位态**，满足：① 不产生可供 Dispatch 的 reservation receipt；② 不作为"已完成"被恢复程序或别的请求观察；③ 只在本 operation 的 COMMITTED 决策后才推进为 `CONSUMED`。外部执行层只认 `COMMITTED` 决策 + 两份 `CONSUMED` receipt，不认 `pending`（`DESIGNED`）。
- **Lease 撤销**：P3/P4 成功后、DECISION 前 Lease 被撤销 → 该 reservation 至多处于 pending；DISPATCH 门控要求二次校验 Lease `active`，已撤销则整笔转 ABORT + 补偿，不 Dispatch（依赖 §8.5.2 的 fencing 方向，当前 `BLOCKED`）。
- **Reservation 部分提交时的 Dispatch 门控（R5 澄清，原「A 完成、B 未完成」）**：此处"完成/未完成"**仅指 reservation/授权状态的推进，不指 Child 外部执行结果**。当 A、B 两份 reservation 尚未全部达到门控要求时，**不发起任何 Child Dispatch**；不存在"A 的外部效果先于 B 发生"由本门控保证的含义。DISPATCH 门控为**合取条件**：`决策==COMMITTED ∧ reservation_A==CONSUMED ∧ reservation_B==CONSUMED ∧ A/B Lease 均 active`。任一不满足 → 不 Dispatch，进入恢复。`pending`/半 COMMIT 态对外部执行不可见（回应"A 的 reservation 已 COMMIT、B 的 reservation 未推进"与"半完成态被当作已完成"两个问题）。**门控通过之后**，A、B 的**独立外部执行仍可能出现部分成功**（如 A 执行成功而 B 失败）；该情况**不受本门控消除**，见 §8.5.1（外部效果原子性 `NOT_CLAIMED`）。
- **数据库中间态 vs 最终授权状态 vs 外部 DISPATCH**：三者严格分层——`pending/INTENT` 是**数据库中间态**（可回滚、外部不可见）；`COMMITTED/ABORTED` 决策是**最终授权状态**；DISPATCH 是**唯一不可逆外部效果**，只在最终状态为 COMMITTED 且合取条件成立时发生。
- **R4 新增——Lease 检查与 Dispatch 之间的竞争窗口**：门控读取两 Lease `active` 与执行入口实际产生外部效果之间存在 **TOCTOU 窗口**：门控读到 `active` 后，某 Lease 可能在真正 Dispatch 前被撤销，而执行入口仍使用刚才的检查结果发起调用。**二次读取状态不构成原子保护**。R4 明确：`active` 只表示"门控检查时刻的状态"，**不表示**"执行时刻仍然有效"。在 fencing/epoch 或等价原子保护落地前（当前无，见 §8.5.2），该竞争窗口保持 `BLOCKED`，不得把"门控时 active"写成"执行时一定有效"。这同时是 §8.5.1"门控只是启动前置、不是效果保证"的具体体现。

#### 8.5.4 DECISION 记录与恢复协议（回应审查 D；R4 增加成立前提）

冻结如下要素（`DESIGNED`，实现 `BLOCKED`；不实现 2PC、不引入分布式事务框架）：

- **决策记录持久化域**：单一协调器权威域内一张 `collaboration_decisions` 表，主键 `collaboration_operation_id`；字段至少含 `state ∈ {PREPARING, COMMITTED, ABORTED}`、`decision_at`、`participants[]`、决策依据摘要。COMMITTED/ABORTED 由协调器在其单库内原子写一次（不可改写）。
- **参与者准备记录**：每个域以 `(collaboration_operation_id, participant_id)` 唯一键持久化本地 PREPARE 结果（P1 的 `INTENT`、P3/P4 的 `pending reservation`），使恢复程序可枚举"哪些域已准备"。
- **跨 4+ 域关联**：以 `collaboration_operation_id` 为唯一关联键，A/B 子操作 `operation_id` 由它派生并登记在决策记录 `participants[]`；所有 PREPARE 记录、决策、reservation receipt 均携带该键，禁止用裸 `operation_id` 单独关联。
- **恢复规则**（以决策记录为唯一真相源）：
  1. 崩溃在**写决策前**（无 COMMITTED/ABORTED 记录）：重启后查询全部参与者准备记录；全部已准备且未撤销 → 补写 COMMITTED 并推进；否则写 ABORTED + 补偿回滚各域 pending/INTENT。
  2. 崩溃在**写决策后**（已有 COMMITTED）：幂等推进各域到终态；只在所有域终态 + 合取条件成立后才允许 DISPATCH。已 COMMIT 某域不会导致单边 Dispatch。
  3. **响应丢失**：以持久化的决策记录判定，不再依赖调用方是否收到响应；重放请求按 `(collaboration_operation_id, 决策)` 幂等返回既有结果，不重复消费/扣费/Dispatch。
  4. **部分 COMMIT**：COMMITTED 后只推进了部分域 → 恢复按决策记录继续推进剩余域（幂等），期间 DISPATCH 门控不放行，直至合取条件成立。

**R4 新增——最终一致性的成立前提（条件性活性保证）**：上述"收敛到 COMMITTED/ABORTED 二值"**不是无条件保证**，仅在下列前提全部成立时才成立（缺一则不得推断终态）：

1. 协调器持久化的决策记录**未丢失、未损坏**（否则无法以它为真相源判定 COMMITTED/ABORTED）；
2. **所有参与者数据库最终恢复可访问**（若某参与者 DB 长期不可用，恢复程序无法确认其准备状态，不得据此推断"全部已准备"或"未准备"）；
3. 参与者准备记录**具有持久性与幂等性**（记录丢失/损坏时不能简单推断其准备成功）；
4. **不存在未解决的撤销竞争**，或 fencing/epoch 机制已实现并生效（§8.5.2；当前无 → 并发撤销下无法保证稳定收敛）；
5. **恢复程序最终持续运行**（活性前提；若反复崩溃或不调度，中间态可长期停留）。

**不满足前提时的行为（`DESIGNED`，当前 `BLOCKED`）**：状态保持 `RECOVERY_PENDING` / `BLOCKED`，对外不产生"成功/失败"终态、不放行 DISPATCH、不自动提交；**不得为得到二值结果而推断或强制提交**。恢复期间的半完成态对外部执行不可见（§8.5.3）。这是活性（liveness）保证而非安全性（safety）无条件保证；安全性侧一律 fail closed。

#### 8.5.5 本节能保证与不能保证（诚实边界，R4 收缩）

- **能保证（`DESIGNED`，实现 `BLOCKED`）**：① **DISPATCH 启动前置门控**——门控合取条件成立前不发起任何 Child Dispatch；② **条件性最终一致性**——仅当 §8.5.4 五项前提全部满足时收敛到 COMMITTED/ABORTED；③ 单库内 `state_version` 条件提交防重复消费。
- **不保证（`NOT_CLAIMED`，R4 核心收缩）**：**外部效果原子性 / 双 Child 外部执行不可分割 / 无单边外部效果**——门控只是启动前置条件，A 已执行、B 未执行的单边外部结果在崩溃/下游失败时无法消除（§8.5.1）；源码中无协作级共同执行入口、下游 prepare/activate 屏障、fencing token、outbox 或 2PC，故不虚构该保证。普通幂等 outbox 也不能自动解决两个外部效果之间的部分成功。
- **不保证 / `BLOCKED`**：跨库数据库状态原子性；Lease 检查与 Dispatch 之间竞争窗口的消除（无 fencing，§8.5.3）；Registry 撤销的 TOCTOU 消除（无 fencing，§8.5.2）；无条件最终一致性（前提缺一不可，§8.5.4）；追溯撤销与 exactly-once；在决策记录/协调器/恢复协议/fencing/共同执行入口 **全部实现并测试前**声称 MA-12 已可执行——此前 MA-12 保持 `BLOCKED`，C-2/C-3 未落地则判 NO-GO。禁止用"看起来原子"的两阶段写法或"门控通过"冒充外部效果原子性。
- 现有 `BEGIN IMMEDIATE`（`coordinator.py:527,1010,1139`）、事务内 `LeaseInactive` 复查（`coordinator.py:1055-1061`）、`state_version` CAS（`store.py:782-805`）只在各自单库内有效，均**不是**跨库原子原语；`threading.Lock`（`server.py:154`）仅进程内串行化。

---

## 9. 现有代码复用分析

| 能力 | 现有实现（VERIFIED） | 复用方式（DESIGNED） |
| --- | --- | --- |
| 单 Agent 三证明验证 | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`（O2 5PI / R_auth 17PI / B318 3PI） | 两组各调用一次，**不重写** |
| R_auth 身份/任务/分配承诺 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:311-356,511-547` | 复用 PI[2,3,4,6,15]，**不改电路** |
| trusted root 链 | `p2_5_1_c1_resource_edge_root_trust` + `check_resource_edge_root_commit` | 每组各自锚定 |
| ParentDelegation v1 wire/验签 | `src/online_budget/parent_delegation.py`、`parent_registry.py:1236-1290` | P→A、P→B 各一份 |
| Runtime 委托预检/Proof Gate | `parent_delegation_runtime.py:288-424`、`agent_runtime.py:147-291` | 每路径各跑一次；PI[2] 信任绑定为**新增项**（§4.4） |
| 预算/reservation/撤销 | `coordinator.py`（`BEGIN IMMEDIATE`、事务内撤销复查）、`grants.py`、`adapter.py` | 两条 Lease 独立；L 在其上定义 |
| 幂等/版本原语 | `idempotency_records` 主键（`store.py:80-92`）、`state_version` CAS（`store.py:782-805`）、`operation_id UNIQUE`（`:172`） | manifest 状态机直接复用 |
| Task 记录链 | `server.py:1638-1714`（config root + parent 继承）、`tasks.root_task_commitment`（`store.py:47-64`） | 作为 web_root_task_ref 可信来源（§4.4） |
| DB schema | `store.py:21-64` agents/delegations/tasks + `:161` parent_delegation_credentials | 复用任务承诺字段；新增 manifest 状态表见 §10 |
| 真实 Groth16 fixture + CLI | P6-B-2 冻结的 fixture/CLI | 两组各自生成/验证（C-2/C-3） |

明确结论：**现有三证明 verifier 不应重写**；P6-B-1 已确认 Trusted Root Anchor 完整实现，`NO_CHANGE_REQUIRED`；无需新增电路公共输入即可落地 manifest 绑定与 R1 四项语义。

---

## 10. 新增模块与修改文件预测

> 以下均为**预测**（`DESIGNED` / `BLOCKED`），本阶段不实施、不创建、不修改。

| 项 | 预测 | 是否本阶段实施 |
| --- | --- | --- |
| 新增公共输入 | 否（复用现有 R_auth PI；manifest_digest 为可信参数） | 否 |
| 修改 R_auth 电路 | 否 | 否 |
| 修改 O2 / B318 | 否 | 否 |
| 新增组合验证 crate | 独立 crate（工作名 `p6_c1_multi_agent_composition`），依赖三证明 verifier，不改三个电路 crate | 否 |
| Root Task 可信绑定 | 组合器 + 可信 Task 记录读取 + signer 权威校验（§4.4）；生产当前缺失 | 否（C-2/C-3 前置） |
| 修改 Runtime Gate | 新增组合层入口，消费两份已验证证明 + manifest + Task 记录 | 否 |
| 修改 DB schema | 新增 `collaboration_manifests` 与 `collaboration_manifest_states`（含 nonce 唯一约束、state_version） | 否 |
| manifest 签名工具 | 部署侧 pinned signer key 与签名/验签工具、key 轮换配置 | 否 |
| Root Mapping 权威 | 唯一映射权威 + PI[2] 可信生成来源 + 签发者/组合器核验接口（§4.4）；生产当前全缺 | 否（C-2/C-3 硬前置，未建立则 NO-GO） |
| 线性化事务域 | 方案 A 统一事务域当前 `BLOCKED`；采用方案 B：DISPATCH 启动前置门控 + 持久决策记录 + 参与者准备记录 + 恢复协议（§8.5）。保证=门控前置 + 条件性最终一致性；**外部效果原子性 `NOT_CLAIMED`**（无协作级共同执行入口/下游屏障，R4）；数据库状态原子性 `NOT_CLAIMED`（非 2PC）；fencing/共同执行入口方向 `BLOCKED` | 否（C-2/C-3 决定；门控未满足不 Dispatch，未实现则 MA-12 NO-GO） |
| 复用 P6-B-2 fixture/CLI | 是 | 否（C-2/C-3 用） |

---

## 11. 第一版实现范围

冻结决策表（R1 新增三项标注）：

| 决策 | 冻结选择 |
| --- | --- |
| Agent 数量 | 固定两个 Child |
| 委托深度 | 保留 ParentDelegation v1 单跳（remaining_depth=0） |
| Root Task | 一个共同根任务；须满足 §4.4 可信绑定（R1） |
| Task 分配 | 每个 Child 一个独立 Subtask |
| 身份绑定 | 每份 R_auth 独立绑定终端 Agent（PI[15]） |
| 证明组合 | 两组 O2 + R_auth + B318（六份证明，各自三证明验证） |
| 跨 Agent 验证 | 新增可信组合验证层（非 ZK 递归/聚合） |
| 完整参与者集合 | CollaborationManifest（pinned signer key 验签） |
| Root Task 可信来源 | 唯一映射权威持久化 `web_root_task_ref ↔ root_task_commit` + 可信 PI[2] 生成来源 + 组合器独立核验；签名≠真相（R2，`BLOCKED`） |
| Manifest 防重放 | 按 signer+nonce 全局唯一、持久化状态机、一次性消费；一次协作=一 operation 含两子操作，双子全提交才完成（R1/R2） |
| 原子性 | 方案 B 提供 **DISPATCH 启动前置门控 + 条件性最终一致性**（R4 收缩）；**外部效果原子性 `NOT_CLAIMED`**、数据库状态原子性 `NOT_CLAIMED`；DISPATCH 门控合取 + 决策记录 + 恢复协议；fencing/协调器/共同执行入口当前 `BLOCKED` |
| Resource Scope | 第一版移除，非目标（R1） |
| 共享预算 | 第一版不实现层级预算（每 Lease 独立 + 全局上限） |
| 串谋模型 | 第一版暂缓（MA-10 对抗基线，不做可证安全声明） |
| Halo2 | 不在本阶段考虑 |

第一版最小闭环（**目标规格；映射权威、跨库协调器、fencing 与协作级共同执行入口当前 `BLOCKED`**）：两条单跳委托 + 两组三证明 + 一份已签名 manifest（含 Root Task 映射权威核验与 nonce）+ 一个可信组合器（C1–C13）+ 双 Lease 预算 + DISPATCH 启动前置门控 + 决策记录/恢复协议（门控前置 + 条件性最终一致性）+ MA-01~09/11/12 攻击测试。组合关系判定为 Host+签名+可信记录+映射权威保证（`NOT_CLAIMED`：非 ZK 组合证明，非数据库状态原子性，**非外部效果原子性**）。

---

## 12. 非目标与暂缓事项

- **非目标**：修改 O2/R_auth/B318 电路；新增证明公开输入；递归/聚合证明；可信集合完整性与 Root Task 来源的 ZK 证明；任意 N Agent 通用协议；多跳委托/委托树；层级预算；**跨 Agent 资源策略与 Manifest `resource_scope`（R1）**；生产 Gateway 装配；Halo2 对照；**跨库原子性（R1）**；**外部效果原子性 / 双 Child 外部执行不可分割（R4，`NOT_CLAIMED`）**；协作级共同执行入口与下游 prepare/activate 屏障（R4，超出第一篇论文范围）。
- **暂缓**：MA-10 串谋可证安全（第二版）；跨 root task 的资源共享策略；资源根是否要求 A/B 一致。
- **BLOCKED**：§10 全部实现项（C-2/C-3 边界）；生产 Root Task 可信绑定与其唯一映射权威/PI[2] 可信生成来源（§2.3/§4.4，R2）；方案 A 统一事务域、方案 B 的跨库 prepare/commit 协调器与恢复协议、双 reservation 跨库提交编排（§8.5）；fencing/epoch 与 Lease/Dispatch 竞争消除（§8.5.2/§8.5.3）；无条件最终一致性（§8.5.4，前提不满足则 `RECOVERY_PENDING`）。
- 不修改 `src/`、`web/`、`experiments/`、schema、wire、任何电路；不触碰历史阶段 worktree；不启动 C-2。

---

## 13. P6-C-2 衔接建议（R1 更新）

1. **组合器负例骨架**：以 MA-09 为核心，构造两组各自合法但跨关系不一致的三证明，验证 C1/C2/C3/C4/C5/C9 逐一 fail closed。
2. **Root Task 映射权威（R2 硬前置）**：先建立唯一 mapping authority（持久化 `web_root_task_ref ↔ root_task_commit`）、PI[2] 可信生成来源、签发者凭证与组合器独立核验（C12、MA-05(f)/MA-09(f)）。**这是前置中的前置**：未建立前不得声称 Root Task 可信，签名者的字段相等不算闭环；否则本阶段判 NO-GO。
3. **manifest 信任与状态层**：pinned signer key 验签、`manifest_digest` 计算、nonce 唯一约束、`collaboration_manifest_states` 状态机；落实"一次协作=一 operation + 两子操作 fingerprint"的消费语义（C11/C13、MA-07/08）。
4. **原子性方案决策与收紧（R2/R3/R4）**：默认走方案 B，目标明确为 **DISPATCH 启动前置门控 + 条件性最终一致性**（R4 收缩）——实现 DISPATCH 门控合取、持久决策记录、参与者准备记录、`collaboration_operation_id` 关联与崩溃恢复（§8.5.3/§8.5.4），并证明"门控未满足不 Dispatch / 前提满足时收敛二值 / 无重复扣费"（C13、MA-11/12）。**不追求、也不声称外部效果原子性**：若研究需要"无单边外部效果"，须新增协作级共同执行入口或下游 prepare/activate 屏障并证明（超出第一篇论文范围，`BLOCKED`）。P2 撤销 TOCTOU 与 Lease/Dispatch 竞争需 fencing/epoch（当前无，方向 `BLOCKED`）；最终一致性须满足 §8.5.4 五项前提，否则 `RECOVERY_PENDING`。若改走方案 A 须先完成存储共置。任一方案未实现并测试前，MA-12 保持 `BLOCKED`/NO-GO，**不得冒充已实现原子性或把未成立协议性质当作已冻结保证**。
5. **复用而非重写**：三证明验证直接调用 `ThreeProofVerifier`；每组用 P6-B-2 的 fixture/CLI 生成真实 Groth16 证明。
6. **委托与预算层负例**：MA-01/02/03/06/11 走现有 `parent_delegation_runtime` / `RuntimeProofGate` / budget 路径，复用现有测试夹具。
7. **明确断言边界**：每个攻击测试断言"REJECT + 具体检查项 C#/错误码 + 二值状态结果"，并记录"组合关系是 Host+签名+可信记录判定，非 ZK 证明"。
8. **C-2 不越界**：不改电路、不新增 PI、不改 wire；若测试暴露语义无法支持某绑定，回到本冻结文档修订，而非就地改实现。

---

## 修订与验收记录

| 项 | 值 |
| --- | --- |
| 原始 Parent SHA | `93286cf3d096d860b0a37914810245536ef1e82d`（P6-C-1） |
| R1 Parent SHA | `182d4e329ca49ad6759ef3b5473f37f3857a108f` |
| R2 Parent SHA | `ae6fc11fb1e89f02ea2c460c08cce3888a5e3809` |
| R3 Parent SHA | `f64651e8344fd63cbe075ff1dcf2dfb45a574ca5` |
| R4 Parent SHA | `fa2a5b9e87a36a18f0337ec1a2f6dc49aca900e5` |
| 本轮（R5）Parent SHA | `252eac31951b056b3541123bbf550af1d05fca3c` |
| 本轮 Parent 唯一父提交 | `fa2a5b9e87a36a18f0337ec1a2f6dc49aca900e5`（门禁核对通过） |
| 门禁 | 来源仓 clean、Parent 对象存在、唯一父提交正确、目标分支不存在、目标 worktree 路径不存在——五项全通过 |
| 允许修改文件数 | 1（本文件） |
| R1 四项修订 | Root Task 可信绑定（§2.3/§4.4/C12）、Resource Scope（§3.3，移除为非目标）、Manifest 防重放（§4.5/C13）、MA-12 线性化（§8.5） |
| R2 四项修订 | ①Root Mapping 权威/生成者/核验者 + 签名≠真相（§4.4/C12，`BLOCKED`）；②一次协作=一 operation 含两子操作语义（§4.5）；③MA-12 二选一决策：方案A `BLOCKED`、方案B prepare/commit（§8.5/C13）；④源码不支持者明确 `BLOCKED`，未虚构原子能力 |
| R3 修订（历史，仅 MA-12 + 字段命名） | ①语义三分（§8.5.1）：明确方案B=外部执行原子性+最终一致性，非数据库状态原子性（`NOT_CLAIMED`）；②P1 定为持久化条件提交、P2 撤销 TOCTOU 诚实声明无 fencing 故 `BLOCKED`（§8.5.2）；③pending reservation 隔离/可见性 + DISPATCH 门控合取（§8.5.3）；④决策记录持久化域/参与者准备记录/operation ID 关联/恢复规则（§8.5.4）；⑤能保证 vs 不能保证清单（§8.5.5）；⑥§4.4 三字段命名澄清（引用标识/摘要/PI[2]）。C13/MA-12/§11/§12/§13 同步对齐 |
| R4 修订（历史，仅 MA-12 保证收缩） | ①语义四分（§8.5.1）：**撤回 R3 的"外部执行原子性/无单边外部效果"声称**，改为"DISPATCH 启动前置门控（`DESIGNED`）+ 外部效果原子性 `NOT_CLAIMED` + 条件性最终一致性"；②源码定点核实无协作级共同执行入口/下游 prepare-activate 屏障/fencing/outbox/2PC（`execute_prepared` 单 operation 入口、hook 非屏障）；③Lease 检查与 Dispatch 竞争窗口显式声明、无 fencing 保持 `BLOCKED`（§8.5.3）；④最终一致性改为带五项前提的条件性活性保证，前提不满足则 `BLOCKED`/`RECOVERY_PENDING` 不自动提交（§8.5.4）；⑤§8.5.5 能保证/不保证清单同步。C13/MA-12/§8.4/§10/§11/§12/§13/Mermaid 图同步对齐 |
| **R5 修订（本轮，仅两处措辞澄清）** | ①§8.5.3「A 完成、B 未完成」改为「Reservation 部分提交时的 Dispatch 门控」：明确"完成/未完成"仅指 reservation/授权状态推进、不指 Child 外部执行结果；门控通过后两 Child 独立外部执行仍可能部分成功、不受门控消除（指向 §8.5.1）；②§8.5.1「部分消费/部分扣费」改为三层严谨表述：全链提交=恢复协议在前提满足时的最终授权状态收敛目标、不代表任意时刻无部分状态，数据库中间态允许暂时部分提交、恢复完成前 `RECOVERY_PENDING` 不放行 Dispatch、不延伸到外部执行效果。协议模型/源码/电路/MA 范围均不变 |
| R2/R3 源码核实 | `native.rs:822` 硬编码 `"root-task-001"`；`host.rs:27-36` trusted 值来自 pinned configuration；生产零 root_task 引用；`web/runtime_execution.py:483` reservation 按 Agent 分库；`parent_registry.py:121` 独立 revocations.sqlite3 且 R3 再核对无 epoch/fencing 字段；`store.py:782-805` CAS、`coordinator.py:527,1010,1055-1061` 均单库内有效 |
| 一致性检查 | PI 索引统一 `PI[n]` 0-based + logical 对照；C1–C13 与 MA-01~MA-12 检测位置逐项对齐；C12/C13 保持 `DESIGNED`；新增/未实现能力均标 `DESIGNED`/`BLOCKED`/`NOT_CLAIMED`，未写成 `VERIFIED`；**R4 已撤回外部效果原子性声称**，全文不再把"门控通过"写成"无单边外部效果"；最终一致性标为条件性 |
| 停止条件自查 | 未触发（MA-12 保证已收缩到协议实际能力并明确不保证项；未扩大第一版范围；只需设计冻结，不需改源码/schema/wire；不实现 2PC、不引入分布式事务框架、不新增协作级执行入口；fencing/跨库原子/外部效果原子性缺位按任务包保持 `BLOCKED`/`NOT_CLAIMED` 而非虚构） |
| 目标状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 下一阶段 | P6-C-2（不自动启动） |
