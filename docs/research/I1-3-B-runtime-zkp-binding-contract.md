# I1.3-B-DESIGN-001-R1 — Runtime ↔ ZKP Binding Contract（修订版）

- 状态：设计稿 R1（冻结候选），未实现、未修改任何电路、源码或测试
- 原任务提交：`939793a9a9dff55c833d7afa35f2d0aa34dc6881`
- 固定父提交：`20052debf32bac62f2456c9ae29254e7df2fa902`
- Publish root HEAD：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`
- 本文件是本轮唯一变更

> R1 的核心修正：R_auth **已经存在结构化的 Request Body 承诺**（`op/target/resource_commit/
> arguments_commit/requested_cost/exec_agent_commit/allocation_state_commit/selected_edge_id` 全部
> 进入 `request_ref`，再进入 `o2_request_commit` 与 `op_digest`）。因此绑定 Runtime 不需要重造
> 一套全新承诺，**首选方案是把这些已受约束的 witness 暴露为 public input，由 Host 重算比较**，
> 而不是新增 `runtime_*` 承诺再跨证明连线。O2 与 B318 在本方案下无需修改。

---

## 1. 背景与问题定义

I1.3-A 报告 `BLOCKED_BINDING_CONTRACT_MISSING`：三证明只对抽象 Fr 负责，没有任何前像契约把
Agent 身份、Lease/Grant、operation_id、tool/schema、arguments_digest、resource_root、scope、amount
与证明连接起来。

R1 需要回答：**在已有 R_auth 结构化请求约束之上，最小的绑定改造是什么？**

结论先行：

- 最小改造 = R_auth 新增 4–6 个 public input（不新增约束），O2/B318 不变；
- 仍需一次 VK 重建与 wire 白名单更新；
- Agent 身份仍需要 Host 侧可信注册表，电路只证明"该身份承诺参与了请求"；
- 若要求支持任意工具名（超出 `op∈{1,2}`、`target∈{1,2,3}` 的固定宇宙），必须扩展电路。

---

## 2. 源码审计证据（固定基线）

| 组件 | 路径 | 结论 |
|---|---|---|
| Runtime 入口 | `src/online_budget/agent_runtime.py:36-130` | 授权 → ToolCallBinding → allocation consume → execute；无证明输入 |
| Allocation 参数 | `src/online_budget/agent_runtime.py:16-33` | `RuntimeAllocationAdmission{resource_root_id, scope_id, amount}` 为部署侧配置 |
| 结构化任务字段 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs:923-951` | `op`、`target`、`resource_commit`、`role_id`、`arguments_commit`、`requested_cost` 均为 witness 并受约束 |
| Scope 成员关系 | 同上 `:953-1000` | `op/target/role/resource` 必须在终端 scope 内；`requested_cost ≤ cap`（u64） |
| Task 承诺链 | 同上 `:1002-1047` | `subtask_commit → assignment_commit → task_commit`（Poseidon）并等于公开值 |
| 结构化 Request Body | 同上 `:1049-1110` | 15 字段 Poseidon → `request_ref`，并等于 `expected_request_ref` witness |
| O2 承诺闭合 | 同上 `:1112-1138` | `o2_request_commit = Poseidon(D_REQUEST, request_ref, rho_req)`；`op_digest = Poseidon(D_OPERATION, req_op, req_target, o2_request_commit, anchor_tag)`，均约束等于公开值 |
| O2 边绑定 | 同上 `:1140-1155` | `o2_edge_binding_commit = Poseidon(D_EDGE, schema, o2_request_commit, selected_edge_id, nonce)` |
| 交叉一致性 | 同上 `:1077-1087` | `req_*=task.*` 全部 `enforce_equal`，不存在第二份可漂移副本 |
| R_auth 宿主 | `.../src/host.rs:74-96, 108-133, 162-179` | 字段搬运 + root commit 比较；无 Runtime 字段 |
| O2 电路 | `experiments/halo2_o2_relation/src/lib.rs:938-952` | `op_digest` 前像含 `op, target, request_commit, anchor_tag`；`op↔authorized_op`、`target↔authorized_target` 受约束（`:878, :883`） |
| O2 witness | `experiments/agent_iam_zkp_ac1/src/ac1_witness.rs:39-81` | 全为自由标量，无签名材料 |
| Root Trust | `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:24-140` | 签名、freshness、按 scope 防回滚 |
| B318 | `experiments/p2_5_1_b3_e2e_composition/src/lib.rs:49-106` | `expected_*` 三字段，成员关系电路 |
| 字段白名单 | `web/proof_service.py:46-90, 165-217` | 仅 9 顶层项与 5/13/3 个 Fr；未知字段拒绝 |
| Python 编码工具 | `src/online_budget/e1_encoding.py:7, 24-30` | 明确"不计算 Poseidon 承诺"；使用 Pallas Fp，与非本电路曲线不同 |
| 项目结论 | `docs/research/B2-3-0-resource-allocation-contract.md:234, 292` | 证明与 Coordinator 预算状态"无任何绑定" |

---

## 3. Runtime 调用上下文（修订）

| 字段 | 语义 | 可信来源 | 与证明的连接（R1 结论） |
|---|---|---|---|
| `agent_subject` | 稳定身份 | Backend 会话 + 身份注册表 | 通过注册表映射到 `subject_agent_commit` / `exec_agent_commit`（Host 注册表） |
| `lease_id` / `grant_id` | 授权关系 | 服务端授权存储 | 与 R_auth 的凭证链/assignment 语义无直接字段；Host 绑定，电路不识别字符串 |
| `operation_id` | 操作/幂等键 | 服务端生成 | 不进入电路；用于 Host 幂等与重放防护 |
| `tool_name` + `tool_schema_hash` | 工具与版本 | 服务端注册表 | 经 Host 映射表映射到 `(op, target)`；**映射表是新增契约** |
| `arguments_digest` | 参数摘要 | Runtime ToolCallBinding | 映射到 `arguments_commit`（Fr），Host 重算比较 |
| `resource_root_id` / `scope_id` | 资源根与范围 | 部署配置 | 映射到 ResourceEdgeRoot / `selected_edge_id` / `resource_commit`，由 Root Trust + Host 配置承担 |
| `amount` | 本次额度 | 部署配置 | 与 `requested_cost` 的关系需契约化（见 §6） |
| `allocation_state_commit` | 分配状态承诺 | 可信分配状态机 | 已是 R_auth 公开输入，Host 重算比较 |
| `request_lifecycle_id` | 防重放 | Backend | 不进入电路；Host 唯一约束 |

---

## 4. R_auth 结构化请求约束审计（本轮重点）

### 4.1 字段级审计（行号取自固定提交）

| 字段 | witness 来源 | 电路表达式/约束 | public input | Host 重算 | 与 Runtime 绑定 |
|---|---|---|---|---|---|
| `op` | `task.op`（`:923`） | 约束 `op = 1 + op_bit`，即 `op ∈ {1,2}`（`:933-935`）；并须命中终端 scope 的 `selected_op_bits`（`:953-957`）；同时进入 `subtask_commit`（`:1011`）与 `request_ref`（`:1100`，经 `req_op == op` 于 `:1083`） | 间接（`o2_op_digest`） | 否 | **UNBOUND**（无工具名映射；宇宙仅 2 值） |
| `target` | `task.target`（`:924`） | `target = 1 + b0 + 2b1`、`b0*b1=0` → `{1,2,3}`（`:937-947`）；命中 scope（`:959-966`）；进入 `subtask_commit`（`:1012`）与 `request_ref`（`:1101`，经 `:1084`） | 间接 | 否 | **UNBOUND**（宇宙仅 3 值） |
| `resource_commit` | `task.resource_commit`（`:925`） | 与 `selected_resource_ids[j]` 做等值乘积求和并要求非零（`:973-991`）；进入 `subtask_commit`（`:1013`）与 `request_ref`（`:1102`，经 `:1085`） | 间接 | 否 | **HOST_VERIFIED 候选**：需 Host 由 `resource_root_id/scope_id` 查表得到同一 Fr |
| `arguments_commit` | `task.arguments_commit`（`:927`） | 进入 `request_ref`（`:1104`，经 `:1086`）；无其它语义约束 | 否 | 否 | **UNBOUND**（值可自由选取；Host 看不到） |
| `requested_cost` | `task.requested_cost`（`:928`） | u64 范围（`:929`）；`≤ selected_cap`（`:993-1000`）；进入 `request_ref`（`:1105`，经 `:1087`） | 否 | 否 | **UNBOUND**（与 `amount` 无契约） |
| `selected_exec_agent` | 凭证选择结果（`:1029`） | 进入 `assignment_commit`；与 `req_exec_agent_commit` 相等（`:1082`），后者进入 `request_ref`（`:1098`） | 否 | 否 | **UNBOUND**（Fr 承诺，无字符串映射） |
| `subject_agent_commit` | 凭证 witness（`:349`） | 参与凭证链承诺；**未见与 `selected_exec_agent` 的等式约束** | 否 | 否 | **UNBOUND / EVIDENCE_GAP** |
| `allocation_state_commit` | `request.allocation_state_commit`（`:1072-1073`） | 与公开值 `expected_allocation_state_commit` 相等（`:1078`）；进入 `request_ref`（`:1099`） | 是 | 否 | **UNBOUND**（语义未定义，仅"公开值==witness"） |
| `request_ref` | 由 15 字段 Poseidon 重算（`:1089-1110`） | 等于 `expected_request_ref` witness（`:1110`）；再进入 `o2_request_commit`（`:1113-1121`） | 间接（`o2_request_commit`） | 否 | **UNBOUND**（Host 无 Poseidon 实现，见 §5.3） |
| `o2_request_commit` | Poseidon(D_REQUEST, request_ref, rho_req)（`:1113-1121`） | 等于 `expected_o2_request_commit`（`:1122`） | 是 | 否 | 经 O2 交叉检查与抽象承诺闭合 |
| `op_digest` | Poseidon(D_OPERATION, req_op, req_target, o2_request_commit, anchor_tag)（`:1127-1137`） | 等于 `expected_o2_op_digest`（`:1138`） | 是 | 否 | 经 O2 交叉检查闭合 |

### 4.2 关键结论

1. **R_auth 已经把"请求内容"结构化并约束到 `op_digest`**，包括参数承诺与成本；O2 的
   `op_digest` 必须与它相等（Host 检查），所以只要 Host 能确认这些字段的值，三证明整体
   就已经对同一个抽象请求闭合。
2. 目前缺的不是"电路关系"，而是**可见性**：`arguments_commit`、`requested_cost`、
   `exec_agent_commit`、`subject_agent_commit`、`resource_commit` 都不是 public input，Host 无法
   比较它们与真实调用的值。
3. `op`/`target` 的取值宇宙被电路硬编码为 `{1,2}` / `{1,2,3}`（`:933-947`），因此
   **工具名不能任意映射**；可支持的工具有上限，超出必须改电路。
4. `allocation_state_commit` 只是公开值与 witness 相等（`:1078`），不证明"额度状态正确"；
   它进入 `request_ref` 只是让状态值参与请求承诺。
5. `subject_agent_commit` 与 `selected_exec_agent` 之间**未发现等式约束**；这是一个必须补证的
   证据缺口（可能由凭证链其它约束间接保证，需电路作者确认）。

### 4.3 复用方案比较（回答 §4.2 的 A/B/C）

| 方案 | 内容 | 新增约束 | 新增公开输入 | VK 影响 | 安全性 |
|---|---|---|---|---|---|
| A. 完全复用现有字段 | 不改电路，只靠现有 public inputs | 0 | 0 | 无 | **不可行**：Host 无法看到 `arguments_commit` 等 |
| B. 复用现有字段 + 暴露最小集合 | 将已有 witness 暴露为 public input（`arguments_commit`、`requested_cost`、`exec_agent_commit`、`subject_agent_commit`，必要时 `resource_commit`/`selected_edge_id`） | **0**（只是新增实例列） | 4–6 | 需重建 VK / `vk_set_id` | **可达 CIRCUIT_CONSTRAINED**：public input 受电路约束，Host 重算比较 |
| C. 新增独立 Runtime 承诺 | 新增 `runtime_*` 并跨证明连线 | 多条新约束 | 多条 | 最大 | 语义最直观，但改动与审计成本最高 |

**推荐 B（最小暴露）**，理由：不新增语义约束，只把已有受约束值"显影"；O2/B318 无需改动；
Host 只需重算这 4–6 个值。

### 4.4 字段映射矩阵（不得因同名而合并）

| Runtime 字段 | 候选 R_auth 字段 | 是否可等价复用 | 说明 |
|---|---|---|---|
| `tool_name` | `op` / `target` | **否（除非新增映射表且限制工具数）** | 电路宇宙 `{1,2}`×`{1,2,3}`；映射表是新的 Host 契约 |
| `tool_schema_hash` | 无 | 否 | 需进入 `arguments_commit` 前像或独立公开字段 |
| `arguments_digest` | `arguments_commit` | **可（Fr 映射后）** | 需定义 Fr 转换并与 Host 重算一致 |
| `amount` | `requested_cost` | **需契约确认** | `requested_cost` 是单操作成本上限内的数值；与 allocation 消费额度的关系必须显式规定（建议要求 `amount == requested_cost`，否则拒绝） |
| `agent_subject` | `exec_agent_commit` / `subject_agent_commit` | **需注册表** | 字符串 → Fr 承诺的登记必须由可信签发方完成 |
| `resource_root_id` / `scope_id` | ResourceEdgeRoot / `selected_edge_id` / `resource_commit` | **部分（Host+Root Trust）** | 字符串→Fr 的映射由部署配置承担 |
| `lease_id` / `grant_id` | 无 | 否 | 仅 Host 授权层绑定；电路不识别 |
| `operation_id` | 无 | 否 | Host 幂等键 |

---

## 5. Hash-to-Field 与承诺编码规范（修订）

### 5.1 问题

R0 使用 `SHA-256(...) mod r`。256 位输出对 255 位模数做约简时，输出落在 `[0, 2^256)`，约简后
前 `2^256 - r` 个值的概率是后者的 2 倍，偏置约 `2^-255`，实际影响可忽略，但规范上必须写明，
不能只写"可忽略"。R1 采用**有明确标准依据**的方案。

### 5.2 选定方案：RFC 9380 `expand_message_xmd` + `hash_to_field`

```text
expand_message_xmd(msg, DST, len_in_bytes = 48, H = SHA-256)
u = OS2IP(...); field_element = u mod r        # m = 1, L = 48
```

- `L = ceil((ceil(log2(r)) + k) / 8) = ceil((255 + 128)/8) = 48`，因此偏置 < `2^-128`。
- 严格说明：RFC 9380 的 BLS12-381 套件针对基域 `Fp`；本项目把同一 `expand_message_xmd` +
  `hash_to_field` 机制实例化到 **BLS12-381 标量域 `Fr`**（`r = 0x73eda753299d7d48…00000001`）。
  这是"采用 RFC 9380 机制的项目定义实例"，**不是** RFC 认证套件，必须在实现中固定并测试。
- 域分隔：每个承诺使用独立 DST 字符串（见 §5.4），长度 ≤ 255 字节。
- Fr 序列化：32 字节大端；非规范（`≥ r`）一律拒绝。
- 曲线/域一致性：P2.5.1 使用 arkworks BLS12-381 标量域；`e1_encoding.py` 使用的是 Pallas `Fp`
  （`e1_encoding.py:29-30`），**两者不可混用**，必须在实现层显式区分。

候选对比：

| 方案 | 偏置 | 标准依据 | 备注 |
|---|---|---|---|
| RFC 9380 xmd + hash_to_field（推荐） | < 2^-128 | RFC 9380 §5.2/§5.3 | 有参考实现与测试向量格式 |
| SHA-512 宽输出后约简 | < 2^-257 | 统计距离分析 | 简单，但需自行论证 |
| `SHA-256 mod r`（R0） | ≈2^-255 但分布不均 | 无 | 不作为规范 |

### 5.3 Host 侧可计算性（关键约束）

`src/online_budget/e1_encoding.py:7` 明确写明"不计算 Poseidon 承诺，且不得替代"。Python 侧
**没有**与电路一致的 Poseidon 实现。因此：

- 任何要求 Host 独立重算的承诺，**不得使用 Poseidon**（除非新增 Rust/Python Poseidon 实现并
  单独授权）；
- 本方案中 Host 只重算“扁平”承诺（`arguments_commit` 等的 Fr 映射），Poseidon 仅存在于电路内部，
  Host 通过 **public input 相等**获得保证，无需重算 Poseidon。

### 5.4 承诺定义（全部使用同一转换）

```text
Fr(X) = hash_to_field_Fr(msg = X, DST = DST_X, len = 48)

DST_ARGUMENTS   = "OA-RT-ARGUMENTS-v1"
DST_IDENTITY    = "OA-RT-IDENTITY-v1"
DST_OPERATION   = "OA-RT-OPERATION-v1"
DST_ALLOCATION  = "OA-RT-ALLOCATION-v1"
DST_LIFECYCLE   = "OA-RT-LIFECYCLE-v1"
DST_CALL        = "OA-RT-CALL-v1"
```

| 承诺 | 输入（规范字节） | 用途 |
|---|---|---|
| `arguments_commit` | `schema_hash(32) \|\| arguments_digest(32)` | 与 R_auth witness 相等；Host 重算比较 |
| `identity_commit` | `agent_subject(UTF-8 规范化) \|\| key_epoch(u64BE)` | 注册表登记值；与 `exec_agent_commit`/`subject_agent_commit` 比较 |
| `operation_commit` | `lease_id \|\| grant_id \|\| operation_id \|\| tool_name \|\| schema_hash \|\| arguments_digest`（TLV） | Host 幂等/审计与工具映射校验 |
| `allocation_binding_commit` | 见 §6（不含自身状态值） | Host 侧绑定与审计 |
| `lifecycle_commit` | `lifecycle_id(16B)` | 防重放 |

### 5.5 测试向量规范

```text
input_bytes, domain(DST), hash_algorithm(SHA-256), expand_len(48),
output_bytes(32), field_modulus(r), expected_field_element, expected_field_encoding
```

```text
VECTOR_STATUS = NOT_YET_COMPUTED
```

不得伪造数值；实现阶段必须用独立参考实现（RFC 9380 测试工具 + 电路侧 Rust）双向生成并交叉校验，
至少覆盖：空输入、最大长度输入、DST 边界长度、`≥ r` 拒绝路径。

---

## 6. Allocation 承诺（消除自引用）

R0 的 `allocation_commit = H(... tag12=`allocation_state_commit`)` 再要求
`allocation_state_commit == runtime_allocation_commit`，构成自引用/循环。R1 拆分为四个概念：

| 概念 | 定义 | 产生者 | 是否进入电路 |
|---|---|---|---|
| `allocation_state_root_commit` | 分配状态机当前状态的承诺（剩余额度、版本、资源根） | Coordinator 分配状态机（Host） | 以现有 `allocation_state_commit` 公共输入出现 |
| `allocation_state_commit`（R_auth 字段） | 上述状态根在请求中的取值 | 请求构造者（Host） | 是（`:1078` 与 `:1099`） |
| `runtime_allocation_binding_commit` | `Fr(DST_ALLOCATION, resource_root_commit \|\| allocation_state_root_commit \|\| scope_commit \|\| amount(u64BE))` | Host/Runtime | **否**（Host-only，用于审计与幂等） |
| 预算计数 | `global_used_count` / `allocation_used_count`（SQLite） | Coordinator | 否 |

回答 §6 的问题：

1. `allocation_state_root_commit` 来自分配状态机；当前代码中该字段由请求方提供，**没有电路约束其
   语义**，只约束"公开值==witness"（`:1078`）。→ `NEEDS_FURTHER_EVIDENCE`（状态机定义）。
2. 是否由现有电路约束：仅约束取值一致，不约束正确性。
3. 是否绑定 ResourceEdgeRoot：不直接；ResourceEdgeRoot 由 `resource_edge_root_commit` +
   Root Trust 承担（`verifier_adapter.rs:24-140`）。
4. `scope_commit` 来自 Host 配置（`scope_id` → Fr），当前不在电路中。
5. `amount` 与 `requested_cost`：建议契约要求相等；`requested_cost` 已经 u64 且 ≤ 终端 cap
   （`:993-1000`），可与 `amount` 直接比较。→ 标记为**待批准契约**。
6. 状态是否包含剩余/已用/版本：需状态机确认；建议至少包含 `version` 与 `remaining`。
7. 旧证明重放：由 `allocation_state_root_commit` 变更 + Root Trust 防回滚 + Host 幂等共同限制；
   若状态根不随消费变化，则旧证明可重放 → 必须要求状态根随消费推进（待批准）。
8. 与 B318/Runtime 的对应：B318 的 `expected_allocation_state_commit` 已与 R_auth 一致；
   Runtime 侧通过 public input 比较与 Host 消费记录关联，不再构造含自身的哈希。

---

## 7. O2 / R_auth / B318 跨证明闭合（修订）

### 7.1 已有闭合（HOST_VERIFIED）

```text
O2.op_digest            == R_auth.o2_op_digest
O2.request_commit       == R_auth.o2_request_commit
B318.expected_*         == R_auth.*
R_auth.resource_edge_root_commit == 受信 root 承诺
```

### 7.2 R1 新增闭合（Route B 最小暴露）

```text
R_auth public（新增）:
  terminal_arguments_commit
  terminal_requested_cost
  terminal_exec_agent_commit
  terminal_subject_commit
  （可选）terminal_resource_commit / terminal_selected_edge_id

Host 重算比较:
  terminal_arguments_commit == Fr(DST_ARGUMENTS, schema_hash || arguments_digest)
  terminal_requested_cost   == amount                （待批准契约）
  terminal_exec_agent_commit == registry(agent_subject, key_epoch)
  terminal_subject_commit    == registry(agent_subject, key_epoch)   （若与 exec 不同则分别登记）
```

因为：

- 这些值在电路中已进入 `request_ref`（`:1089-1110`）、`o2_request_commit`（`:1113-1121`）、
  `op_digest`（`:1127-1138`），并被 O2 的 `op_digest` 交叉检查锁定；
- 暴露为 public input 后，Host 可以比较；比较通过即意味着"该证明只能对这一个参数/成本/身份成立"。

**注意**：这一步不是"新增语义约束"，电路仍是原有关系；安全性来自"公开值必须等于 Host 重算值"。

### 7.3 不需要改 O2 / B318 的理由

- O2 的 `op_digest` 由 R_auth 重算并宿主比较；R_auth 的 `request_ref` 已包含参数与成本；
  故 O2 通过 `op_digest` 间接受绑，无需新增字段。
- B318 只闭合 `expected_*` 三值，不承载额外语义，无需修改。

### 7.4 仍需单独验证的关系

| 关系 | 现状 | 责任 |
|---|---|---|
| `subject_agent_commit == selected_exec_agent` | 未发现电路约束 | 证据缺口，需电路作者确认或新增约束 |
| `tool_name → (op,target)` | 无 | 新增 Host 映射表（受支持工具上限 2×3） |
| `scope_id / resource_root_id → selected_edge_id/resource_commit` | 无 | Host 配置 + Root Trust |
| `amount == requested_cost` | 无 | 待批准契约（建议强制） |
| `allocation_state_root_commit` 正确性 | 无 | 分配状态机 |

---

## 8. Agent 身份承诺来源与边界

| 概念 | 载体 | 当前状态 |
|---|---|---|
| 稳定身份 | `agent_subject`（Backend 会话 + 注册表） | Host 可信 |
| 当前执行 Agent | `selected_exec_agent`（assignment，`:1029`） | 电路承诺，无字符串映射 |
| Credential 主体 | `subject_agent_commit`（`:349`） | 电路承诺；与 exec agent 关系待证 |
| 终端凭证 | `terminal_credential_commitment`（public input） | 电路约束 |
| Lease 授权 | `lease_id` + Coordinator 记录 | Host 可信，电路不识别 |
| Grant 执行授权 | `grant_id` + Executor Authorization | Host 可信，电路不识别 |
| Web 会话主体 | 登录态 | Host 可信 |

结论：

- **禁止**把前端传入的 `agent_id` 当身份来源；
- 必须新增 Host 注册表：`agent_subject → (identity_commit, key_epoch, status)`，由凭证签发流程写入；
- A 使用 B 的证明：`terminal_exec_agent_commit != registry(A)` → 拒绝；
- 轮换：`key_epoch` 进入 `identity_commit`；旧 epoch 的证明按策略拒绝或仅审计；
- 电路能证明的是"该承诺参与了请求并满足链式关系"，**不能**证明"字符串 agent_subject 就是该承诺"——
  这一层永远是 Host 注册表信任。

---

## 9. 路线 A/B/C 重新评估

### 9.1 路线 A-min（推荐目标态）：暴露已有 witness

- 改动：R_auth 新增 4–6 个 public input（无新约束）；重建 VK、更新 `vk_set_id`、wire 白名单
  （`proof_service.py:46-90`）、fixture export（`tests/run_web_proof_e2e.py:135-200`）。
- 安全性：达到 `CIRCUIT_CONSTRAINED`（针对这些字段），依赖上述 Host 重算。
- 限制：工具宇宙受 `op/target` 约束；任意工具需 A-full。

### 9.2 路线 A-full：扩展工具语义

- 需把 `tool_name`/`schema_hash` 摘要编码为新 witness 并进入 `request_ref`，同时扩展
  `op`/`target` 宇宙或替换为哈希承诺；新增约束、VK、wire、fixture 全面变更。
- 成本最高，审计面最大；仅在必须支持任意工具时采用。

### 9.3 路线 B：Host 签名绑定

`RuntimeBindingRecordV1{operation_id, call_commit, authorization_request_id, vk_set_id,
proof_bundle_digest, allocation_binding_commit, issued_at, expires_at, binding_key_id, signature}`。

- 签名密钥：独立于 Gateway/Executor 的绑定密钥，存放在 Backend KMS/HSM；
- 存储：`UNIQUE(operation_id, call_commit)`，一次性 lifecycle；
- Host 失陷：可把任意有效证明绑定到任意调用 → 只剩访问控制与审计，**不得宣称 ZKP 保证**；
- 与 ZKP 关联：记录中保存 `proof_bundle_digest` 与 `vk_set_id`，供审计复验。

### 9.4 路线 C：混合

```text
C-1：路线 B（过渡，标注 HOST_VERIFIED）
C-2：路线 A-min（目标，CIRCUIT_CONSTRAINED）
```

两阶段共用同一 `arguments_commit`/`amount`/`agent_subject` 语义与重算函数；C-1 的记录格式保留
`call_commit` 与 `proof_bundle_digest`，C-2 上线后旧 bundle（旧 `vk_set_id`）必须默认拒绝。

### 9.5 结论

`RECOMMENDATION = C`（C-1 立即，C-2 需授权）。
`CIRCUIT_EXTENSION_REQUIRED = YES`（仅 public input 暴露，不新增约束；若需任意工具则升级为 A-full）。

---

## 10. Web Backend 契约（更新）

```text
Frontend（仅意图）
  → Web Backend Authentication（会话 → agent_subject）
  → Trusted Agent Identity Resolution（注册表 → identity_commit/key_epoch）
  → Lease / Grant Resolution（服务端存储）
  → Runtime Context Construction（operation_id/lifecycle_id、schema、arguments_digest）
  → Runtime Commit Recalculation（§5.4 的 Fr 映射）
  → Proof Service（三证明 + Root Trust + public input 比较）
  → Cross-Proof Consistency（O2/R_auth/B318）
  → Budget Admission（仅通过后）
  → Trusted Tool Executor
  → Audit & State（记录 call_commit、outcome、receipt、binding record）
```

- 前端只提交意图；身份、租约、额度、工具 Schema 全部服务端解析。
- Proof Service 返回 HTTP 200 后必须再检查 `outcome == VALID`；`PROOF_INVALID` → 拒绝（403）；
  `ROOT_UNTRUSTED` → 拒绝（503）且单独告警，不得与前者合并。
- 超时/崩溃/格式错误/未知 outcome → fail closed，禁止降级执行。
- 重试：`operation_id + call_commit` 幂等；已接受结果复用，不重复消费。

---

## 11. 攻击分析（14 项）

| # | 场景 | 前提/能力 | 当前能否阻止 | 修订后责任层 | 验证方式 | 剩余信任 |
|---|---|---|---|---|---|---|
| 1 | A 复用 B 的证明 | 持有 B 的 bundle | 否 | A-min + 注册表 | `terminal_exec_agent_commit ≠ registry(A)` → 拒绝 | 注册表 |
| 2 | 跨 operation 重放 | 旧 bundle | 否 | Host 幂等 + 生命周期 | 同 `operation_id` 不同 lifecycle → 拒绝 | 存储 |
| 3 | 修改 tool_name | 改请求 | 否 | Host 映射表 + `arguments_commit` | 改 tool → 重算 Fr 不等或映射缺失 → 拒绝 | 映射表 |
| 4 | 修改 schema hash | 改注册表 | 否 | `arguments_commit` 前像含 schema | 改 schema → 拒绝 | 注册表 |
| 5 | 修改 arguments | 改参数 | 否 | `arguments_commit` public input | 改参数 → 拒绝 | 无 |
| 6 | 修改 amount/scope | 改配置 | 否 | `requested_cost` + allocation binding | 改额度/范围 → 拒绝 | 状态机 |
| 7 | Allocation 状态回滚 | 旧状态证明 | 部分 | Root Trust 防回滚 + 状态根 | 旧 `allocation_state_commit` → 拒绝 | 状态机 |
| 8 | 替换 resource root | 替换 bundle | 部分 | Root Trust | root commit 不等 → `ROOT_UNTRUSTED` | 发布者密钥 |
| 9 | 跨 Web 请求重放 | 重放请求 | 否 | 存储唯一键 | 第二次 → `EXACT_DUPLICATE`/`REJECTED` | 存储 |
| 10 | 生命周期标识替换 | 改 lifecycle | 否 | `lifecycle_commit` + 存储 | 不匹配 → 拒绝 | 存储 |
| 11 | 伪造 Host 绑定记录 | 无签名密钥 | 否（C-1 后为是） | 绑定密钥 | 签名失败 → 拒绝 | KMS/HSM |
| 12 | Hash-to-Field/编码不一致 | 控制一侧实现 | 否 | 固定向量测试 | 跨语言向量 diff → 失败即拒绝发布 | 测试流程 |
| 13 | 证明 Bundle 版本混用 | 旧 `vk_set_id` | 否 | Proof Service 白名单 | 未知 vk_set_id → 拒绝 | 配置 |
| 14 | Lease/Grant 撤销后仍使用 | 旧授权 | 部分是（Executor 校验） | 授权层 + Host | 撤销状态检查 → 拒绝 | 授权存储 |

所有拒绝路径必须断言：`global_used_count` 不变、`allocation_used_count` 不变、`dispatches` 不变。

---

## 12. 兼容性与性能

- O2 / B318 电路不变；仅 R_auth 的实例列（public inputs）增加 4–6 个，约束数不变 → 证明时间
  影响预计在噪声级，但必须以实测为准（`NEEDS_FURTHER_EVIDENCE`）。
- 旧证明（旧 `vk_set_id`）在 C-2 上线后默认拒绝；如需过渡，必须显式配置白名单，并标注降级风险。
- `e1_encoding.py` 不得用于本契约的任何 Fr 计算（域不同，且无 Poseidon）；实现阶段需新增
  独立的 `runtime_binding_encoding` 模块。
- Wire 请求体新增字段 → `proof_service.py` 白名单与 `wire.rs` 同步更新，旧客户端 fail closed。

---

## 13. 未决问题（含获取方法）

| 编号 | 问题 | 获取方法 |
|---|---|---|
| O1 | `subject_agent_commit` 与 `selected_exec_agent` 是否已有隐含等式约束 | 审计凭证选择与 assignment 全部约束（`circuit.rs` 全部 `enforce_equal`），或询问电路作者 |
| O2 | `requested_cost` 与 allocation `amount` 的语义关系 | 与 Coordinator 分配状态机所有者确认；建议契约 `amount == requested_cost` |
| O3 | `allocation_state_root_commit` 的前像（remaining/used/version） | 阅读分配状态机实现与 `B2-3-0` 契约，形成字段表 |
| O4 | `tool_name → (op,target)` 映射表的业务来源 | 产品/授权域确认可用工具集合（≤2×3） |
| O5 | RFC 9380 实例在 Fr 上的参考实现与向量 | 实现阶段用参考库生成并与 Rust 交叉验证 |
| O6 | R_auth public input 扩容后的实测性能 | 在实验环境 benchmark（证明生成/验证/proof size） |
| O7 | 注册表存储与轮换流程 | 身份/凭证签发流程设计（需单独文档） |

---

## 14. 后续授权清单（更新）

| 授权项 | 内容 | 前置 |
|---|---|---|
| AUTH-C1 | `RuntimeBindingRecordV1` + 幂等存储 + fail-closed 测试 | 本文档通过 |
| AUTH-C2-PI | R_auth 暴露 4–6 个 public input；重建 VK/`vk_set_id`；wire/fixture 更新 | O1/O2/O4 结论 |
| AUTH-C2-ENC | 新增 `runtime_binding_encoding`（RFC 9380 实例、Fr 序列化、测试向量） | O5 |
| AUTH-C2-REG | Agent 身份注册表（subject→commit、key_epoch、撤销） | O7 |
| AUTH-C2-RT | Runtime gate 接入：授权 → 证明 → prepare → 预算消费 | C1 完成 |
| AUTH-C2-FULL | 若需任意工具：扩展 `op/target` 语义（A-full） | O4 结论 |

---

## 15. 自检

- 仅修改本文档；未改源码、测试、电路、witness、public inputs、Rust Adapter、VK、fixture、Web API。
- 所有关键判断附固定基线路径与行号；新增结论来自本轮对 `circuit.rs:923-1155` 的实际阅读。
- 区分 `CIRCUIT_CONSTRAINED / HOST_VERIFIED / ROOT_TRUST_VERIFIED / RUNTIME_RECOMPUTED /
  AUDIT_ONLY / UNBOUND`；未把跨证明 Host 检查表述为电路约束。
- 未伪造测试向量（`VECTOR_STATUS = NOT_YET_COMPUTED`）。
- 未宣称 Host-only 方案具备电路级保证。
