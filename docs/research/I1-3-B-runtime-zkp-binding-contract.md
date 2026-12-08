# I1.3-B-DESIGN-001-R3.2.1 — Runtime ↔ ZKP Binding Contract（R3.2.1 状态机一致性修订）

- 状态：R3.2.1 定点修订稿，待独立审查；未实现、未修改任何电路、源码或测试
- 当前基线提交：`dc93cc3caa510c35e8e564fec10879ff0905540a`
- 原固定父提交：`20052debf32bac62f2456c9ae29254e7df2fa902`
- Publish root HEAD：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`

### 修订记录

| 版本 | 主要变化 |
|---|---|
| R2 → R3 | 补全 call_commit 与四个子承诺的 TLV/DST 编码；幂等键改为 `UNIQUE(operation_id)`；`amount == requested_cost` 强制；新增 Resource 映射契约；Checklist 扩至 29 项 |
| R3 → R3.1 | ① `RuntimeBindingRecordV1` 独立 TLV 与签名输入、公钥选择、撤销/epoch 规则；② 幂等状态机（PENDING→…→SUCCEEDED/FAILED/RECONCILIATION_REQUIRED）与崩溃矩阵、外部副作用边界；③ 修正 `selected_edge_id` 保证边界（仅 Host，电路无成员约束）；④ 新增 C1 CanonicalFr(LE) ↔ Runtime Fr(BE) 转换规范；⑤ 统一文档版本为 R3.1 |
| R3.1 → R3.2 | ① 修正 SIG_DOMAIN 长度为 24 字节；② 幂等重试按状态分流（中间态不再返回虚构最终结果，恢复时重新检查信任状态）；③ 区分 PENDING 提交前/后崩溃；④ 明确 `RELEASED` 为预留记录状态与预算释放事务边界；⑤ 区分确定性失败与副作用不确定 |
| R3.2 → R3.2.1 | ① 统一 `PROOF_VERIFIED` 重试规则（复用结果仅限当前信任成立，每次恢复重查 Root/撤销/有效期/快照）；② `BUDGET_RESERVED` 增加 `RECONCILIATION_REQUIRED` 迁移，并限定 `FAILED` 仅在释放确认且无副作用时；③ §13.5.4 明确 `RECONCILIATION_REQUIRED` 同时覆盖释放与副作用不确定 |

本文件的约定分类：

- **设计契约**：§7、§8、§9、§13.5、§13.6、§14（不含标注项）。
- **已有源码证据**：§2、§4（O1 CLOSED）、§14.2 的 `resource_commit` 成员约束（`circuit.rs:973-991`）、
  `selected_edge_id` 仅为 witness（`circuit.rs:1068`）、C1 LE 编码（`identity.rs:101, 140`）。
- **待 I1.3-C 实现**：Checklist 中标 `IMPLEMENTATION_REQUIRED` 的全部条目。
- **NEEDS_FURTHER_EVIDENCE**：O3、O8、O9、O10、O11（见 §17）。

---

## 1. 问题定义

I1.3-A 报告 `BLOCKED_BINDING_CONTRACT_MISSING`。R2 的目标是给出**可冻结、可实现、可测试**的绑定契约，
并明确哪些关系由电路约束、哪些由 Host 重算、哪些仍依赖注册表或状态机。

结论：

- 绑定所需字段**已经存在于 R_auth 的 Request Body**，无需重造承诺；
- 最小改造 = 将这些字段以 public input 方式暴露（方式 A，零新增约束），重建 VK；
- O2 / B318 不需要修改；
- Agent 身份字符串 → Fr 的映射必须由 Host 注册表承担，电路只证明"该承诺在请求中"；
- 工具名受 `op∈{1,2}`、`target∈{1,2,3}` 限制，任意工具需 A-full。

---

## 2. 源码审计证据（固定基线）

| 组件 | 路径 | 结论 |
|---|---|---|
| Runtime 入口 | `src/online_budget/agent_runtime.py:36-130` | 授权→Binding→消费→执行；无证明输入 |
| Allocation 参数 | `src/online_budget/agent_runtime.py:16-33` | 部署侧 `resource_root_id/scope_id/amount` |
| 结构化任务字段 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs:923-951` | op/target/resource/arguments/cost 为 witness 并受约束 |
| Scope 成员与成本 | 同上 `:953-1000` | `op/target/role/resource` 命中终端 scope；`cost ≤ cap` |
| Task 承诺链 | 同上 `:1002-1047` | subtask→assignment→task（Poseidon） |
| Request Body | 同上 `:1049-1110` | 15 字段 Poseidon → `request_ref` |
| O2 承诺闭合 | 同上 `:1112-1138` | `o2_request_commit`、`op_digest` 重算并等于公开值 |
| 连续 active 前缀 | 同上 `:747-756` | `cred[0]=cred[1]=active`；`active[i]·(1-active[i-1])=0` |
| 终端选择器 | 同上 `:864-895` | `selector_i = active_i·(1-active_{i+1})`；`selected_exec_agent = Σ selector_i·subject_agent_commit_i` |
| 终端凭证约束 | 同上 `:914` | `selected == expected_terminal_credential_commitment` |
| 请求一致性 | 同上 `:1077-1087` | `req_*` 与 task 字段全部相等 |
| PublicInputs 顺序 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:305-337` | 13 个 Fr，顺序固定（`as_vec`） |
| native 终端函数 | 同上 `:462-491` | `terminal_index` 取 **最后一个 active**；`terminal_agent_commit_native` = 该凭证 `subject_agent_commit` |
| native 公开输入 | 同上 `:738-760` | `public_inputs_native` 与电路同源 |
| 曲线依赖 | `.../Cargo.toml` | `ark-bls12-381 = 0.5.0`（R_auth 为 BLS12-381 **Fr**） |
| O2 曲线 | `experiments/halo2_o2_relation/Cargo.toml` | `midnight-curves`（BLS12-381 标量域实现） |
| 参数规范化 | `src/online_budget/tool_binding.py:10-12, 46-73` | `python-canonical-json-v1`；`agent-tool-arguments-v1`；digest 为 `"sha256:"+hex` |
| Canonical JSON | `src/online_budget/canonical.py:13-25` | `sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False`，UTF-8 |
| JSON 允许值 | `src/online_budget/tool_binding.py:15-44` | 仅 null/str/bool/int64/list/object；**拒绝 float**；key 必须 str |
| Python 编码工具 | `src/online_budget/e1_encoding.py:7, 29-30` | 不计算 Poseidon；使用 Pallas Fp（≠ BLS12-381 Fr） |
| Proof Service 白名单 | `web/proof_service.py:46-90, 165-217` | 9 顶层项 + 5/13/3 Fr；未知字段拒绝 |
| Root Trust | `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:24-140` | 签名、freshness、按 scope 防回滚 |
| B318 | `experiments/p2_5_1_b3_e2e_composition/src/lib.rs:49-106` | `expected_*` 三字段 |
| 项目结论 | `docs/research/B2-3-0-resource-allocation-contract.md:234, 292` | 证明与 Coordinator 预算状态无绑定 |
| C1 Fr 编码 | `experiments/p2_5_1_c1_resource_edge_root_trust/src/identity.rs:101, 140` | `CanonicalFr::from_canonical_le_bytes`（little-endian） |
| `selected_edge_id` | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs:1068, 1103, 1151` | 仅 `new_witness` 并进入 edge binding，无 edge 集合成员约束 |

---

## 3. Runtime 调用上下文

| 字段 | 可信来源 | 与证明/电路的关系 |
|---|---|---|
| `agent_subject` | Backend 会话 + 注册表 | 经注册表映射为 Fr，与 `selected_exec_agent` 比较（O1 已闭合） |
| `lease_id` / `grant_id` | 服务端授权存储 | Host 授权层；电路不识别字符串 |
| `operation_id` | 服务端生成 | Host 幂等；不进入电路 |
| `tool_name` / `tool_schema_hash` | 服务端注册表 | 经映射表 → `(op,target)`；schema 参与 `arguments_commit` |
| `arguments_digest` | `ToolCallBinding` | → `arguments_commit`（Fr），Host 重算比较 |
| `resource_root_id` / `scope_id` | 部署配置 | → `selected_edge_id` / `resource_commit`；Root Trust |
| `amount` | 部署配置 | 契约要求等于 `requested_cost`（待批准） |
| `allocation_state_commit` | 分配状态机 | 已是 R_auth 公开输入 |
| `request_lifecycle_id` | Backend | Host 防重放；不进入电路 |

---

## 4. R_auth 结构化请求约束审计

### 4.1 字段级

| 字段 | witness 来源 | 电路约束 | public input | Host 重算 | 状态 |
|---|---|---|---|---|---|
| `op` | `task.op`（`:923`） | `{1,2}`（`:933-935`）；命中 scope（`:953-957`）；进 subtask/request_ref（`:1011, :1100`） | 间接 `o2_op_digest` | 否 | CIRCUIT_CONSTRAINED（取值域受限） |
| `target` | `task.target`（`:924`） | `{1,2,3}`（`:937-947`）；命中 scope（`:959-966`）；进入链（`:1012, :1101`） | 间接 | 否 | CIRCUIT_CONSTRAINED |
| `resource_commit` | `task.resource_commit`（`:925`） | 等于终端 scope 某 active 资源（`:973-991`）；进入链（`:1013, :1102`） | 否 | 需配置查表 | HOST_VERIFIED 候选 |
| `arguments_commit` | `task.arguments_commit`（`:927`） | 进入 `request_ref`（`:1104`，经 `:1086`） | 否（R2 建议暴露） | 需 Fr 映射 | UNBOUND（R2 后 HOST_VERIFIED） |
| `requested_cost` | `task.requested_cost`（`:928`） | u64（`:929`）；`≤cap`（`:994-1000`）；进入链（`:1105, :1087`） | 否（建议暴露） | 与 amount 比较 | UNBOUND（R2 后 HOST_VERIFIED） |
| `selected_exec_agent` | 选择器结果（`:888`） | `Σ selector·subject_agent_commit`；进入 assignment（`:1029`）与 request（`:1082, :1098`） | 否（建议暴露） | 需注册表 | **CIRCUIT_CONSTRAINED（O1 CLOSED）** |
| `subject_agent_commit` | credential witness（`:349`） | 参与凭证链；由选择器选中 | 间接 | 注册表 | CIRCUIT_CONSTRAINED（作为终端身份） |
| `allocation_state_commit` | `request.`（`:1072`） | `== expected`（`:1078`）；进入 `request_ref`（`:1099`） | 是 | 需状态机 | HOST_VERIFIED（语义未证明） |
| `request_ref` | 15 字段 Poseidon（`:1089-1110`） | `== expected_request_ref`（`:1110`） | 间接 | 否（无 Poseidon） | CIRCUIT_CONSTRAINED |
| `o2_request_commit` | **Poseidon(D_REQUEST, request_ref, rho_req)** | `== expected`（`:1122`） | 是 | 否 | CIRCUIT_CONSTRAINED |
| `op_digest` | Poseidon(D_OPERATION, req_op, req_target, o2_request_commit, anchor_tag)（`:1127-1137`） | `== expected`（`:1138`） | 是 | 否 | CIRCUIT_CONSTRAINED |

**注意（针对 R0 表述的修正）**：`o2_request_commit` 的完整定义见 `:1113-1121`，其中
`request_ref` 是电路重算值；R0 文本引用的 "H(D_REQUEST, request_ref, rho_req)" 省略了 Poseidon
上下文，R2 以电路为准。

### 4.2 O1：身份关系审计结论 = CLOSED

证据链：

1. **连续 active 前缀**（`:747-756`）：`cred_vars[0]` 与 `cred_vars[1]` 强制 active；对 `i≥2`，
   `active_i · (1 - active_{i-1}) = 0`，即不存在"inactive 之后又 active"的凭证。
2. **终端选择器**（`:880-886`）：`selector_i = active_i · (1 - active_{i+1})`（最后一槽为 `active_i`）。
   由于前缀连续，**恰好一个** `selector_i = 1`，且其索引等于最后一个 active 凭证。
3. **执行 Agent 取值**（`:888`）：`selected_exec_agent = Σ selector_i · subject_agent_commit_i`，
   等价于"最后一个 active 凭证的 subject_agent_commit"。
4. **终端凭证公开值**（`:914`）：`selected == expected_terminal_credential_commitment`；`selected`
   同样是 `Σ selector_i · credential_commit_i`（`:887`）。
5. **native 侧一致**（`native.rs:476-484`）：`terminal_index()` 用 `.rev().find(active)` 取最后一个
   active，`terminal_agent_commit_native()` 返回其 `subject_agent_commit`，与电路语义一致。
6. **请求侧一致**（`:1082`）：`req_exec_agent_commit == selected_exec_agent`。

结论：

- 终端选择器唯一性：**已证明**（由连续前缀 + 乘积式选择器保证）。
- 电路 `selected_exec_agent` 与 native `terminal_agent_commit_native()` 一致：**已证明**（同一定义，
  且 `public_inputs_native` 使用 native 函数，电路使用同一选择器语义）。
- `subject_agent_commit` 是终端凭证主体身份；`selected_exec_agent` 是该主体的执行身份（同一 Fr）。
- **O1 = CLOSED，不需要新增等式约束。**

仍需 Host 承担的部分（不是缺口，是分层）：

- `agent_subject`（字符串）→ `subject_agent_commit`（Fr）的注册表映射；
- Lease/Grant 与 Assignment 的业务一致性（电路只证明请求内容，不证明租约状态）；
- Web 会话身份（Host 认证）。

因此 Runtime 注册表**必须**解析"当前执行 Agent"（`selected_exec_agent`），而不是任意凭证主体；
A 使用 B 的凭证会在 `selected_exec_agent` 与注册表比较时失败。

### 4.3 复用结论

| 方案 | 新增约束 | 新增 public input | 可行性 |
|---|---|---|---|
| A. 完全复用（不改电路） | 0 | 0 | 不可行（Host 看不到 witness） |
| **B. 暴露已有 witness（R2 推荐）** | **0**（见 §7.2 方式 A） | 4–6 | 可行 |
| C. 新增独立 `runtime_*` 承诺 | 多条 | 多条 | 不必要 |

---

## 5. Hash-to-Field（修正）

### 5.1 直接模约简的错误（R1 已纠正，R2 固化）

对 `x = SHA-256(msg) mod r`：

- `2^256 / r ≈ 2.20826`，`floor(2^256/r) = 2`。
- 值域 `[0, 2^256 - 2r)` 的元素有 **3** 个原像，其余 `[2^256 - 2r, r)` 的元素有 **2** 个原像。
- 比例：`(2^256 - 2r)/r ≈ 0.20826` → **约 20.8% 的域元素有 3 个原像，约 79.2% 有 2 个**。
- 因此输出**不是均匀分布**，R0/R1 中"偏置 ≈2^-255、可忽略"的表述错误。
- 标记：`DEPRECATED_UNSAFE_FOR_UNIFORM_HASH_TO_FIELD`。

### 5.2 采用方案

```text
expand_message_xmd(msg = input_bytes, DST = DST_X, len_in_bytes = 48, H = SHA-256)
u = OS2IP(uniform_bytes)          # 384 bit
e = u mod r                        # m = 1, L = 48
```

- 偏置上界 < `2^-128`（384 位输入对 255 位模数）。
- **明确声明**：这是把 RFC 9380 的 `expand_message_xmd`/`hash_to_field` 机制**实例化到
  BLS12-381 标量域**的项目自定义方案；RFC 9380 的 BLS12-381 套件针对基域 `Fp`，本项目**不声称**
  符合任何认证套件。
- 每个承诺使用独立 DST（≤255 字节），禁止共享"统一 DST"。
- Fr 序列化：32 字节大端；`≥ r` 拒绝；跨语言必须逐字节一致。

### 5.3 字段模数审计

| 组件 | 域 | 证据 |
|---|---|---|
| R_auth（Groth16） | BLS12-381 **Fr** | `Cargo.toml: ark-bls12-381 = 0.5.0` |
| O2（Halo2/midnight） | BLS12-381 标量域（midnight-curves 实现） | `halo2_o2_relation/Cargo.toml` |
| E1 / `e1_encoding.py` | **Pallas Fp**（不同曲线） | `e1_encoding.py:29-30` |

因此：

- 本契约只使用 BLS12-381 Fr；**不得**用 `e1_encoding.py` 的 `fp_*` 函数；
- 两个 Rust 实现（arkworks 与 midnight）必须通过固定向量证明 Fr 字节一致；
- `NEEDS_IMPLEMENTATION_CONFIRMATION`：midnight-curves 标量域模数与 ark-bls12-381 Fr 是否逐位一致
  （理论上同为 BLS12-381 Fr，但需实现层验证）。

### 5.4 测试向量

```text
input_bytes, dst, hash_algorithm=SHA-256, expand_len=48,
output_bytes=32, field_modulus=r,
expected_field_element, expected_field_encoding
```

```text
VECTOR_STATUS = NOT_YET_COMPUTED
```

实现阶段用 RFC 9380 参考实现与 Rust 侧双向生成；覆盖空输入、最大长度、DST 边界、`≥r` 拒绝。

---

## 6. Allocation 承诺（无自引用）

| 概念 | 定义 | 产生者 | 进入电路 |
|---|---|---|---|
| `allocation_state_root_commit` | 分配状态机状态（remaining/used/version）的承诺 | Coordinator 状态机 | 否（仅语义） |
| `allocation_state_commit`（R_auth 字段） | 上述状态根在请求中的取值 | 请求构造者 | 是（`:1078, :1099`） |
| `runtime_allocation_binding_commit` | `Fr(DST_ALLOCATION, resource_root_commit ‖ allocation_state_root_commit ‖ scope_commit ‖ u64BE(amount))` | Host/Runtime | 否（Host-only，审计/幂等） |
| 预算计数 | `global_used_count` / `allocation_used_count` | Coordinator | 否 |

- 绑定承诺的前像**不包含自身**，消除 R0 的自引用。
- `amount` 与 `requested_cost` 的契约：**强制相等**（`RuntimeAllocationAdmission.amount ==
  terminal_requested_cost == allocation_binding.amount`，见 §13.6），不一致即拒绝；禁止隐式换算。
- 旧证明重放：要求 `allocation_state_root_commit` 随消费推进（含 version），否则旧证明可重放。
  此点依赖状态机定义 → `NEEDS_FURTHER_EVIDENCE`。

---

## 7. A-min：零新增约束的 public input 暴露

### 7.1 两种方式（必须区分）

| 方式 | 做法 | 约束变化 |
|---|---|---|
| **A（推荐）** | 把原 `FpVar::new_witness(...)` 改为 `FpVar::new_input(...)`，后续关系继续使用该变量 | **零新增约束**（变量从 witness 变 instance） |
| B（不推荐） | 保留 witness，新增 public input，再 `enforce_equal` | 每个字段 +1 条约束 |

R2 明确推荐方式 A。方式 A 的实现条件：

- 该字段在电路中只被"读取"、不需要保密（`arguments_commit`、`requested_cost`、
  `exec_agent_commit`、`subject_agent_commit` 均可公开）；
- `AuthScopeChainWitness` 中对应字段改为不再从 witness 取值，或保留但忽略（需同步
  `public_inputs_native`）；
- `PublicInputs::as_vec()` 顺序追加，**尾部追加**以降低旧索引错位风险；
- 电路头部注释"exactly thirteen logical public inputs"必须同步更新。

### 7.2 建议新增的 public inputs（4–6 个）

```text
terminal_arguments_commit
terminal_requested_cost
terminal_exec_agent_commit
terminal_subject_commit        （若与 exec 恒等，可省略）
terminal_resource_commit       （可选）
terminal_selected_edge_id      （可选）
```

Host 重算比较（全部在 BLS12-381 Fr）：

```text
terminal_arguments_commit == Fr(DST_ARGUMENTS, schema_hash[32] ‖ arguments_digest[32])
terminal_requested_cost   == amount                       （强制，见 §13.6）
terminal_exec_agent_commit == registry(agent_subject, key_epoch)
terminal_resource_commit  == config(resource_root_id, scope_id)（见 §14）
```

### 7.3 为什么不需要改 O2 / B318

- O2 的 `op_digest` 与 R_auth 的 `expected_o2_op_digest` 由 Host 比较相等（`host.rs:74-96`）；
- R_auth 的 `op_digest` 由 `req_op/req_target/o2_request_commit/anchor_tag` 重算（`:1127-1138`）；
- `o2_request_commit` 由 `request_ref` 得出，而 `request_ref` 包含 `arguments_commit` 与
  `requested_cost`（`:1104-1105`）；
- 因此暴露上述 public input 后，**O2 间接受绑**，B318 只做 `expected_*` 闭合，无需修改。

### 7.4 同步改动清单（R2 冻结）

| 对象 | 改动 |
|---|---|
| `native.rs::PublicInputs` | 追加字段（尾部） |
| `PublicInputs::as_vec()` | 追加顺序 |
| `public_inputs_native()` | 从 witness 取值 |
| `AuthScopeChainCircuit` / `with_public_inputs*` | 透传字段 |
| `generate_constraints()` | `new_witness` → `new_input`（方式 A） |
| Groth16 setup / PK / VK | **必须重建**；旧 VK 不兼容 |
| Rust Adapter（`wire.rs`） | R_auth public inputs 字段扩展 |
| `web/proof_service.py` | `_RAUTH_FIELDS` 白名单扩展 |
| Web API schema | 请求体新增字段 |
| Runtime recomputation | §7.2 四条比较 |
| fixtures / E2E | 重新导出；旧 proof 拒绝 |

**旧 proof 策略**：`vk_set_id` 必须随 public input schema 版本升级；旧 `vk_set_id` 默认拒绝，
不得"兼容读取"。

---

## 8. `arguments_commit` 端到端生成契约

```text
Runtime Tool Arguments (Mapping)
  → snapshot_arguments()             # tool_binding.py:46-65
  → canonical JSON bytes             # canonical.py:13-25
  → arguments_digest                 # tool_binding.py:67-73
  → arguments_commit (Fr)            # 本契约 §8.2
  → R_auth request.arguments_commit  # circuit.rs:927
  → request_ref → o2_request_commit → op_digest
```

### 8.1 规范化规则（复用现有实现，不新造）

- 序列化：`json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`，
  UTF-8（`canonical.py:13-25`）。
- 允许值：`null`、`str`、`bool`、`int64`、`list`、`object`（key 必须为 `str`）；**拒绝 float**
  （`tool_binding.py:15-44`）。
- Unicode：不做 NFC/NFD 规范化（Python `ensure_ascii=False` + UTF-8 原样）；跨语言实现必须保持
  同一策略，不得一端规范化另一端不规范化。
- 版本：`canonicalization_version = "python-canonical-json-v1"` 参与 digest
  （`tool_binding.py:10, 71`）。
- `arguments_digest` 定义：

```text
digest_json = {"domain": "agent-tool-arguments-v1",
               "canonicalization_version": "python-canonical-json-v1",
               "arguments": <snapshot>}
arguments_digest = "sha256:" + hex(SHA-256(canonical_json_bytes(digest_json)))
```

### 8.2 Fr 映射

```text
arguments_commit = Fr(DST_ARGUMENTS,
                      schema_hash_bytes[32] ‖ arguments_digest_bytes[32])
DST_ARGUMENTS = "OA-RT-ARGUMENTS-v1"
```

- `schema_hash_bytes`：`ToolCallBinding.tool_schema_hash` 的原始 32 字节（去掉 `sha256:` 前缀后
  hex 解码）；
- `arguments_digest_bytes`：同上；
- 二者顺序固定，长度固定 32，无长度歧义；
- `Fr()` 采用 §5.2 的 RFC 9380 实例。

### 8.3 责任边界

| 关系 | 责任 |
|---|---|
| R_auth 中 `arguments_commit` 进入 `request_ref` 并被 `op_digest` 间接绑定 | `CIRCUIT_CONSTRAINED` |
| `arguments_commit` 确实来自当前工具参数 | `HOST_VERIFIED`（Host 用 §8.1/§8.2 重算并比较 public input） |
| 电路直接验证 JSON 字节的 SHA-256 | **未实现**（电路无 SHA gadget）；不得宣称 |

### 8.4 失败处理与迁移

- Host 重算不等 → 拒绝（`BINDING_MISMATCH`），不消费预算、不执行。
- 旧 fixtures：schema 版本升级后必须重新导出；旧 witness（`arguments_commit` 语义不同）不得复用。
- `NEEDS_IMPLEMENTATION_CONFIRMATION`：Rust 侧是否已有 `arguments_commit` 的计算约定（例如
  fixture exporter 如何生成该值），需在实现阶段对齐，避免 Python 与 fixture 使用不同前像。

---

## 9. `call_commit` 规范（完整）

### 9.1 定义

```text
call_commit = Fr(DST_CALL, canonical_call_encoding)
DST_CALL = "OA-RT-CALL-v1"
```

### 9.2 通用编码规则

- 整数：无符号、大端序（`u8`/`u16BE`/`u32BE`/`u64BE`）。
- 长度：`u16BE`，只表示 value 的字节长度，不含 tag 与长度字段自身。
- Fr：32 字节大端；数值必须 `< r`，`≥ r` 拒绝。
- 字符串：UTF-8 原始字节；**不做** NFC/NFD 规范化；长度上限 128 字节（ID 类）或 64 字节
  （名称类，见 §9.3）。
- 字段顺序固定；每个必需 tag 恰好出现一次；禁止未知 tag、重复 tag、缺失 tag、非法长度、尾随字节。
- 所有承诺必须带 `schema_version`；**不同子承诺禁止复用同一 DST**。
- 拒绝规则在编码层统一实现：`canonical_call_encoding` 必须由同一函数产出并被验证端重新计算。

### 9.3 TLV tag 分配表

#### 外层 `call_commit`（DST_CALL = `"OA-RT-CALL-v1"`，schema_version = 1）

| tag | 字段 | 长度 | 编码 |
|---|---|---|---|
| `0x01` | `schema_version` | 1 | `u8 = 0x01` |
| `0x02` | `identity_commit` | 32 | Fr 大端 |
| `0x03` | `operation_commit` | 32 | Fr 大端 |
| `0x04` | `allocation_binding_commit` | 32 | Fr 大端 |
| `0x05` | `lifecycle_commit` | 32 | Fr 大端 |

字节布局（共 `5×3 + 1 + 32×4 = 145` 字节）：

```text
01 0001 01
02 0020 <identity_commit:32>
03 0020 <operation_commit:32>
04 0020 <allocation_binding_commit:32>
05 0020 <lifecycle_commit:32>
```

#### IdentityCommit（DST_IDENTITY = `"OA-RT-IDENTITY-v1"`）

| tag | 字段 | 长度 | 编码 |
|---|---|---|---|
| `0x01` | `schema_version` | 1 | `u8 = 0x01` |
| `0x02` | `agent_subject` | 1–128 | UTF-8，`[a-z0-9._-]` |
| `0x03` | `key_epoch` | 8 | `u64BE`（>0） |

#### OperationCommit（DST_OPERATION = `"OA-RT-OPERATION-v1"`）

| tag | 字段 | 长度 | 编码 |
|---|---|---|---|
| `0x01` | `schema_version` | 1 | `u8 = 0x01` |
| `0x02` | `lease_id` | 1–128 | UTF-8，同上字符集 |
| `0x03` | `grant_id` | 1–128 | UTF-8 |
| `0x04` | `operation_id` | 1–128 | UTF-8 |
| `0x05` | `tool_name` | 1–64 | UTF-8，同上字符集 |
| `0x06` | `tool_schema_hash` | 32 | 原始字节（`sha256:` 前缀剥离） |
| `0x07` | `arguments_digest` | 32 | 原始字节（同上） |

#### AllocationBindingCommit（DST_ALLOCATION = `"OA-RT-ALLOCATION-v1"`）

| tag | 字段 | 长度 | 编码 |
|---|---|---|---|
| `0x01` | `schema_version` | 1 | `u8 = 0x01` |
| `0x02` | `resource_root_commit` | 32 | Fr 大端，`< r` |
| `0x03` | `allocation_state_root_commit` | 32 | Fr 大端，`< r` |
| `0x04` | `scope_commit` | 32 | Fr 大端，`< r` |
| `0x05` | `amount` | 8 | `u64BE`，`0 < amount < 2^64` |

#### LifecycleCommit（DST_LIFECYCLE = `"OA-RT-LIFECYCLE-v1"`）

| tag | 字段 | 长度 | 编码 |
|---|---|---|---|
| `0x01` | `schema_version` | 1 | `u8 = 0x01` |
| `0x02` | `lifecycle_id` | 16 | 原始 16 字节（CSPRNG 或单调计数） |

`lifecycle_id` 唯一性：同一 `operation_id` 只允许一个 `lifecycle_id` 成功进入执行；不同
`operation_id` 之间不复用；泄漏不影响安全性（不参与身份），但参与防重放比较。

### 9.4 DST 与 schema 版本

| 承诺 | DST | schema_version |
|---|---|---|
| `call_commit` | `OA-RT-CALL-v1` | 1 |
| `identity_commit` | `OA-RT-IDENTITY-v1` | 1 |
| `operation_commit` | `OA-RT-OPERATION-v1` | 1 |
| `allocation_binding_commit` | `OA-RT-ALLOCATION-v1` | 1 |
| `lifecycle_commit` | `OA-RT-LIFECYCLE-v1` | 1 |
| `arguments_commit` | `OA-RT-ARGUMENTS-v1` | 1 |

任何 DST 或字段布局变更必须同时升级 `schema_version` 与 `vk_set_id`（C-2）。

### 9.5 Fr 转换与序列化

```text
Fr(DST, bytes) = hash_to_field(expand_message_xmd(bytes, DST, 48, SHA-256), m=1) mod r
```

- 输出恒为 32 字节大端；比较使用字节相等，不比较字符串；
- 跨语言实现必须逐字节一致（Python/Rust/其他）；
- `VECTOR_STATUS = NOT_YET_COMPUTED`（不得伪造示例值；§9.3 的布局示例只说明字节结构，不含
  真实哈希结果）。

### 9.6 使用边界

| 问题 | 答案 |
|---|---|
| 由谁计算 | Host / Runtime（Python），证明生成端不计算 |
| 是否进入 proof public input | **否**（A-min 使用 §7.2 的扁平字段） |
| 是否进入签名记录 | 是（§9.7 的 `RuntimeBindingRecordV1`） |
| 是否进入幂等键 | **否**；幂等键只有 `operation_id`（见 §13.5），`call_commit` 仅用于冲突诊断 |
| C-1 / C-2 是否同一规范 | 是；C-2 仅把部分字段以 public input 暴露 |
| `operation_id`/`lease_id`/`grant_id` 是否分别纳入 | 通过 `operation_commit` 纳入，不单独暴露 |
| 是否等同密码学绑定 | **否**；`call_commit` 是 Host 承诺，只有被电路使用的字段才具备电路保证 |

### 9.7 `RuntimeBindingRecordV1` 完整 TLV 与签名

#### 9.7.1 记录字段表（独立 schema）

| tag | 字段 | 类型 | 编码 | 长度 | 必填 | 空值 | 重复 | 未知 |
|---|---|---|---|---|---|---|---|---|
| `0x01` | `schema_version` | u8 | `0x01` | 1 | 是 | 否 | 否 | 拒绝 |
| `0x02` | `operation_id` | str | UTF-8，`[a-z0-9._-]` | 1–128 | 是 | 否 | 否 | 拒绝 |
| `0x03` | `call_commit` | Fr | 32B 大端，`< r` | 32 | 是 | 否 | 否 | 拒绝 |
| `0x04` | `authorization_request_id` | str | 小写 UUID v4（36 字节，含连字符） | 36 | 是 | 否 | 否 | 拒绝 |
| `0x05` | `vk_set_id` | str | UTF-8，`[A-Za-z0-9._-]` | 1–64 | 是 | 否 | 否 | 拒绝 |
| `0x06` | `proof_bundle_digest` | bytes | 原始 SHA-256 | 32 | 是 | 否 | 否 | 拒绝 |
| `0x07` | `allocation_binding_commit` | Fr | 32B 大端，`< r` | 32 | 是 | 否 | 否 | 拒绝 |
| `0x08` | `issued_at` | u64 | `u64BE`（Unix 秒） | 8 | 是 | 否 | 否 | 拒绝 |
| `0x09` | `expires_at` | u64 | `u64BE`，`> issued_at` | 8 | 是 | 否 | 否 | 拒绝 |
| `0x0A` | `binding_key_id` | str | UTF-8，`[A-Za-z0-9._-]` | 1–64 | 是 | 否 | 否 | 拒绝 |
| `0x0B` | `key_epoch` | u64 | `u64BE`，`> 0` | 8 | 是 | 否 | 否 | 拒绝 |
| `0x0C` | `signature` | bytes | Ed25519 原始 64B | 64 | 是 | 否 | 否 | 拒绝 |

编码规则（与 §9.2 一致）：`tag(u8) ‖ len(u16BE) ‖ value`；tag 严格升序；签名必为最后一个 tag；
未知/重复/缺失/空值/尾随字节 → 拒绝。`signature` 不参与签名输入。

字节布局（未含真实哈希/签名值，仅结构）：

```text
01 0001 01
02 <len> <operation_id>
03 0020 <call_commit:32>
04 0024 <uuid:36>
05 <len> <vk_set_id>
06 0020 <proof_bundle_digest:32>
07 0020 <allocation_binding_commit:32>
08 0008 <issued_at:u64BE>
09 0008 <expires_at:u64BE>
0A <len> <binding_key_id>
0B 0008 <key_epoch:u64BE>
0C 0040 <signature:64>
```

#### 9.7.2 签名输入

```text
unsigned_bytes = TLV(0x01..0x0B，严格升序)
signature      = Ed25519.Sign(sk_binding,
                    "OA-RT-BINDING-RECORD-v1\0" ‖ unsigned_bytes)
```

- 签名域分隔：ASCII/UTF-8 字节，含末尾 NUL，**固定 24 字节**（`OA-RT-BINDING-RECORD-v1\0`）；
- 签名验证方必须用相同规则重算 `unsigned_bytes`，不得按"反转字节/重新排序"等方式猜测；
- Python / Rust 必须产出完全相同的字节串（见 §9.7.4）。

#### 9.7.3 公钥选择与状态检查

```text
binding_key_id + key_epoch
  → Trusted Binding Key Registry（受信 Backend 集合）
  → key 存在？valid_from ≤ now ≤ valid_until？revoked_at 为空？epoch 匹配？
  → Ed25519.Verify(pk, SIG_DOMAIN ‖ unsigned_bytes, signature)
```

失败一律 fail closed，并区分错误码：

```text
KEY_UNKNOWN / KEY_REVOKED / KEY_EPOCH_MISMATCH / RECORD_EXPIRED / SIGNATURE_INVALID
```

记录过期（`now > expires_at`）或 `issued_at` 在未来 → 拒绝。**签名验证不等于 ZKP 证明**；
它只证明记录由受信 Backend 签发。

#### 9.7.4 测试向量与实现清单

```text
VECTOR_STATUS = NOT_YET_COMPUTED（字节布局已定义；哈希与签名不得伪造）
```

I1.3-C 必测：Python canonical bytes、Rust canonical bytes、两者逐字节相等、签名验证成功、
任一字段变更导致签名失败、`key_epoch` 不匹配拒绝、撤销密钥拒绝、未知/重复/缺失 tag 拒绝。

---

## 10. 跨证明闭合与责任分类

```text
CIRCUIT_CONSTRAINED:
  op/target ∈ terminal scope; arguments_commit/requested_cost/exec_agent_commit ∈ request_ref;
  request_ref → o2_request_commit → op_digest → expected_*（R_auth）
  selected_exec_agent == terminal credential subject（O1 CLOSED）
  O2: op_digest 前像约束；op↔authorized_op
HOST_VERIFIED:
  O2.op_digest == R_auth.o2_op_digest; O2.request_commit == R_auth.o2_request_commit
  B318.expected_* == R_auth.*
  Host 重算 §7.2 四个字段并与新增 public input 比较
ROOT_TRUST_VERIFIED:
  resource_edge_root_commit == 受信 root（签名/freshness/防回滚）
RUNTIME_RECOMPUTED:
  arguments_commit / amount / agent_subject 映射 / allocation binding
AUDIT_ONLY:
  authorization_request_id、call_commit（用于日志与幂等）
```

**必须强调**：三证明各自有效 + public inputs 相互一致 + Root Trust 成立，**仍然不够**；
必须再加上 Runtime 重算并与新增 public input 比较，才算"证明对应当前调用"。

---

## 11. Agent 身份分层

| 概念 | 载体 | 保证层 |
|---|---|---|
| 稳定身份 | `agent_subject` | Host 注册表 + Web 认证 |
| Credential 主体 | `subject_agent_commit`（`:349`） | 电路（参与链与终端选择） |
| 当前执行 Agent | `selected_exec_agent`（`:888`） | 电路（终端选择器），O1 CLOSED |
| 终端凭证 | `terminal_credential_commitment`（`:914`） | 电路 |
| Lease 授权 | `lease_id` + Coordinator 记录 | Host |
| Grant 执行授权 | `grant_id` + Executor Authorization | Host |
| Web 会话 | 登录态 | Host |

规则：

- 注册表必须登记 `agent_subject → (subject_agent_commit, key_epoch, status, revoked_at)`；
- Runtime 必须绑定"当前执行 Agent"（`selected_exec_agent`），不得绑定任意凭证主体；
- 不支持把 `lease_id`/`grant_id` 作为身份；
- 轮换：`key_epoch` 进入 `identity_commit`；撤销后旧 proof 拒绝（Host 检查 `status`）。

---

## 12. 路线 A/B/C

| 路线 | 内容 | 新增约束 | VK | 结论 |
|---|---|---|---|---|
| A-min | §7 方式 A 暴露已有字段 | **0** | 重建 | **推荐目标态** |
| A-full | 扩展 op/target 宇宙或加入工具哈希 gadget | 多条 | 重建 | 仅在任意工具必需时 |
| B | `RuntimeBindingRecordV1` 签名记录 | 0（电路外） | 无 | C-1 过渡 |
| C | C-1(B) → C-2(A-min) | 0 | 分阶段 | **最终推荐** |

C-1 记录：

```text
RuntimeBindingRecordV1{
  version, operation_id, call_commit, authorization_request_id,
  vk_set_id, proof_bundle_digest, allocation_binding_commit,
  issued_at, expires_at, binding_key_id, signature
}
```

- `binding_key_id` 使用独立 KMS/HSM 密钥；不得复用 Gateway/Executor 密钥；
- 存储：**`UNIQUE(operation_id)`**（唯一幂等键）；`call_commit` 只用于冲突诊断，不参与唯一约束；
  `lifecycle_commit` 一次性；签名覆盖范围见 §9.7；
- Host 失陷：可把任意有效证明绑到任意调用 → 只剩访问控制与审计，**不得宣称 ZKP 绑定**。

C-2 仍保留 Host 重算（§7.2），因为 public input 只说明"证明中的值"，Host 必须确认该值等于真实调用。

---

## 13. Web Backend 契约

```text
Frontend（意图）
 → Web Backend Authentication（会话 → agent_subject）
 → Trusted Agent Identity Resolution（注册表 → Fr / key_epoch / status）
 → Lease / Grant Resolution（服务端存储，检查撤销与配额）
 → Runtime Context Construction（operation_id/lifecycle_id/schema/arguments_digest）
 → Runtime Commit Recalculation（§8.2、§7.2）
 → Proof Service（三证明 + Root Trust + public input 校验）
 → Cross-Proof Consistency（O2/R_auth/B318）
 → Budget Admission（仅在全部通过后）
 → Trusted Tool Executor
 → Audit & State
```

- 前端只提交意图；身份/租约/额度/工具 Schema 均由服务端解析。
- `HTTP 200` 必须检查 `outcome == VALID`；`PROOF_INVALID` → 拒绝；`ROOT_UNTRUSTED` → 拒绝并单独告警。
- 超时/崩溃/格式错误/未知 outcome → fail closed，禁止降级。

### 13.5 幂等语义（`UNIQUE(operation_id)`）

唯一键：`operation_id`。**不**使用 `(operation_id, call_commit)` 作为唯一约束。

| 情况 | 事务行为 | 返回 |
|---|---|---|
| `operation_id` 不存在 | 在事务内创建幂等记录/状态预留，再进入验证与预算消费 | 正常流程 |
| 已存在且 `call_commit` 相同 | 不消费预算、不执行工具；**按 §13.5.1a 状态分流** | 终态返回结果；中间态返回 `IN_PROGRESS` / `RECOVERY_REQUIRED` 或按安全恢复继续 |
| 已存在但 `call_commit` 不同 | 拒绝；不覆盖原记录、不新建、不消费、不执行 | `IDEMPOTENCY_CONFLICT` |
| 并发同 `operation_id` | `BEGIN IMMEDIATE` 串行化；后获写锁者读到已存在记录并走上面两条分类 | 按分类 |

并发与崩溃说明（设计层，尚未实现）：

- 使用 SQLite `BEGIN IMMEDIATE`（与 `execution_store.py:54-76` 一致）获取写锁，保证"检查并插入"
  原子；唯一键冲突不解析异常文本，回滚后在新事务中回读权威记录再分类。
- 预算消费必须在幂等记录提交**之后**（或同一事务内）执行，禁止"先消费后记录"。
- 进程崩溃：未提交事务整体回滚（无记录、无消费）；事务提交后崩溃则保留已提交状态，不得声称自动回滚。
- `CRASH_RECOVERY_STATUS = IMPLEMENTATION_REQUIRED`（本阶段仅设计）。

#### 13.5.1a 重试按状态分流

| 已有状态 | 重试处理 | 是否重新执行工具 |
|---|---|---|
| `PENDING` | 恢复验证流程；重新检查当前信任状态（Root/撤销/有效期） | 否，直至后续阶段 |
| `PROOF_VERIFIED` | **重新检查**证明有效期、Root 当前状态、撤销、快照一致性；必要时重新验证证明 | 否，直至预算预留 |
| `BUDGET_RESERVED` | 核对原预留凭证与预留状态；只允许幂等恢复或安全释放 | 不得重复预留 |
| `EXECUTING` | 不确定时转入 `RECONCILIATION_REQUIRED` | 禁止盲目重试 |
| `SUCCEEDED` | 返回持久化结果 | 否 |
| `FAILED` | 返回持久化失败结果 | 否 |
| `RECONCILIATION_REQUIRED` | 进入人工/对账流程 | 不自动执行 |

规则：

1. 只有终态 `SUCCEEDED` / `FAILED` 可以直接返回最终结果。
2. 中间态**不得**伪装成已有最终结果。
3. 中间态响应必须明确：`IN_PROGRESS`、`RECOVERY_REQUIRED`，或按安全恢复结果继续。
4. 不同状态恢复不得重复消费预算或重复执行外部工具。
5. Root 撤销、过期、版本回滚、证明过期等条件必须在**每次恢复时重新检查**，不能因为曾经进入
   `PROOF_VERIFIED` 就永久跳过。
6. 以上全部为设计契约，实现标记 `IMPLEMENTATION_REQUIRED`。

#### 13.5.1b 幂等状态机

| 状态 | 进入条件 | 持久化时机 | 允许的下一状态 | 重试 | 失败 |
|---|---|---|---|---|---|
| `PENDING` | 新 `operation_id` 首次到达 | 事务内插入 | `PROOF_VERIFIED` / `FAILED` | 复用该记录 | 标记 `FAILED(reason)` |
| `PROOF_VERIFIED` | 三证明 + Root Trust + Host 重算通过 | 状态更新提交 | `BUDGET_RESERVED` / `FAILED` | 复用验证结果仅限当前信任条件仍成立；每次恢复重新检查 Root/撤销/有效期/快照，必要时重新验证 | `FAILED` |
| `BUDGET_RESERVED` | 预算预留成功（含预留凭证） | 与预留同一事务 | `EXECUTING` / `FAILED`（仅在释放已确认完成且无执行/无外部副作用时）/ `RECONCILIATION_REQUIRED`（释放结果不确定、跨库无法确认或对账未完成） | 核对预留凭证，不得重复预留 | 见 §13.5.4 |
| `EXECUTING` | 工具调用已发起 | 发起**前**写入 | `SUCCEEDED` / `FAILED` / `RECONCILIATION_REQUIRED` | **禁止盲目重试** | 见 §13.5.2 / §13.5.5 |
| `SUCCEEDED` | 工具返回且结果已持久化 | 结果与状态同事务 | 终态 | 返回既有结果 | 不适用 |
| `FAILED` | 确定性失败（验证/授权/预算明确失败，或可证明无外部副作用） | 失败时 | 终态 | 返回原失败 | 不适用 |
| `RECONCILIATION_REQUIRED` | 无法判定外部副作用是否发生（超时/中断/响应丢失） | 检测到不确定时 | 人工/对账后 → `SUCCEEDED`/`FAILED` | 需人工核对 | 不自动重试 |

约束：终态（`SUCCEEDED`/`FAILED`）不可回退；`RECONCILIATION_REQUIRED` 只能由人工或对账任务
关闭；任何状态变更都必须带 `call_commit` 并拒绝不同 `call_commit` 的改写。

#### 13.5.2 崩溃场景矩阵

| # | 崩溃点 | 数据库最终状态 | 预算 | 工具副作用 | 允许自动恢复 | 重试返回 |
|---|---|---|---|---|---|---|
| 1a | `PENDING` 插入事务**提交前**崩溃 | 回滚 → 无记录 | 无 | 无 | 是（重新开始） | 重新创建记录 |
| 1b | `PENDING` 插入事务**提交后**崩溃 | 保留 `PENDING` | 无 | 无 | 是（按 PENDING 恢复） | 恢复验证流程（不返回最终结果） |
| 2 | 验证后、预算预留前 | `PROOF_VERIFIED` 或回滚 | 未消费 | 无 | 是 | 继续预留 |
| 3 | 预算预留后、执行前 | `BUDGET_RESERVED` | 已预留未消费 | 无 | 是（可释放或继续） | 继续执行 |
| 4 | 工具执行期间 | `EXECUTING` | 已预留 | **不确定** | **否** | `RECONCILIATION_REQUIRED` |
| 5 | 副作用已发生、结果未落库 | `EXECUTING` | 已预留 | 可能已发生 | **否** | 人工对账 |
| 6 | 执行成功、结果写入前 | `EXECUTING` | 已预留 | 已发生 | 否（先对账） | 对账后返回既有结果 |
| 7 | 终态写入后重复请求 | `SUCCEEDED`/`FAILED` | 不变 | 不重复 | 是 | 返回既有结果 |

#### 13.5.3 外部副作用边界（不得宣称 exactly-once）

- SQLite `BEGIN IMMEDIATE` 只保证**本地**事务串行化，不保证：
  SQLite 与外部工具原子提交、网络请求恰好执行一次、外部系统副作用可回滚。
- 因此：`EXECUTING` 且无法确认外部结果时必须进入 `RECONCILIATION_REQUIRED`，**禁止盲目重试**。
- 明确区分五层：本地数据库事务 / 预算预留与释放 / 工具执行 / 外部副作用 / 最终结果持久化。
- 本设计**不声称**实现 exactly-once execution；仅承诺"本地状态不重复推进 + 不确定时人工对账"。
- 所有状态转换与恢复逻辑：`IMPLEMENTATION_REQUIRED`（本阶段不改 ExecutionStore/Runtime/Schema）。

#### 13.5.4 预算释放语义（`RELEASED` 是预留记录状态，不是 Execution 状态）

1. `RELEASED` **不是**独立 Execution 状态；它是预算预留记录的状态。
2. 预算账本与 Execution 状态**同一 SQLite 数据库事务**时：释放与状态更新必须原子提交；确定性
   失败且尚未执行工具时，可在同一事务内释放预留并转入 `FAILED`。
3. 两者位于**不同数据库或外部系统**时：不得宣称跨库原子性；必须使用可恢复的释放凭证/对账机制；
   释放状态不确定 → fail closed 进入 `RECONCILIATION_REQUIRED`，不得直接允许重试执行。
4. 释放请求本身必须幂等，不得重复增加可用预算。
5. 释放失败时不得把操作标记为普通 `FAILED` 并假定预算已归还。
6. `RECONCILIATION_REQUIRED` 同时覆盖**预算释放不确定性**与**工具外部副作用不确定性**；预算释放
   未确认完成前，不得将操作标记为普通 `FAILED`，也不得重新执行工具。
7. 全部标记 `IMPLEMENTATION_REQUIRED`。

#### 13.5.5 确定性失败 vs 副作用不确定

| 情形 | 结果 |
|---|---|
| 可证明工具未产生外部副作用 | `FAILED` |
| 工具明确成功且结果已持久化 | `SUCCEEDED` |
| 工具超时、连接中断、响应丢失等无法判断副作用 | `RECONCILIATION_REQUIRED` |
| 已确认副作用发生但结果未持久化 | 对账恢复结果；**不得**简单标记 `FAILED` |
| 工具具备外部幂等键 | 后续实现可利用该能力恢复，但本设计**不声称** exactly-once |

```text
EXACTLY_ONCE_CLAIM = NOT_CLAIMED
```

### 13.6 amount 强制一致

```text
RuntimeAllocationAdmission.amount == R_auth public input terminal_requested_cost
                                  == allocation_binding_commit 中的 amount
```

- Host 在调用 Proof Service **之前**重算三者并比较；任何不一致 → `ALLOCATION_AMOUNT_MISMATCH`。
- 拒绝时：不消费预算、不执行工具、不产生 ACCEPTED 状态，但必须保留拒绝审计记录。
- **不得**引入隐式单位换算、精度舍入或计价转换；若未来确需换算，必须单独定义换算规则、单位、
  舍入与溢出策略及可信来源（新增授权项，不在本契约内）。

---

## 14. Resource 映射契约

### 14.1 对象关系

```text
resource_root_id (Runtime 字符串)
  → 受信 ResourceEdgeRoot 记录（publisher 签名、version、scope 列表、freshness）
scope_id (Runtime 字符串)
  → 该 Root 下的 scope 记录 → 终端 scope（允许的 op/target/role/resource 集合）
selected_edge_id (Fr)
  → 在 scope 覆盖的 active 边中选择的唯一一条边
resource_commit (Fr)
  → 必须命中终端 Credential Scope 的 selected_resource_ids 之一（电路成员约束）
resource_edge_root_commit (Fr)
  → 该受信 Root 的承诺（R_auth 公开输入）
```

### 14.2 逐项定义

| 项 | 规则 | 责任层 |
|---|---|---|
| `resource_root_id → Root` | Host 用部署配置查表；记录必须由受信 publisher 签名、未过期、`version ≥` 本地防回滚锚点 | `ROOT_TRUST_VERIFIED`（C1） |
| `scope_id → scope` | Host 在 Root 的 scope 列表中精确匹配；不存在或多义 → 拒绝 | `HOST_VERIFIED`（配置） |
| `selected_edge_id` | Host 在 scope 覆盖的 active 边中按固定规则选择；零匹配或多匹配 → 拒绝。电路仅把它作为 witness 纳入 `o2_edge_binding_commit`（`circuit.rs:1068, 1103, 1151`），**没有针对 edge 集合的成员约束** | `HOST_VERIFIED` |
| `resource_commit` | 必须等于终端 Credential Scope 的 `selected_resource_ids` 之一（`circuit.rs:973-991` 的等值乘积求和）；Host 重算见 §14.3 | `CREDENTIAL_SCOPE_RESOURCE_MEMBERSHIP` = `CIRCUIT_CONSTRAINED` + `RUNTIME_RECOMPUTED`（取值） |
| `resource_edge_root_commit` | 必须等于受信 Root 的承诺；不等 → `ROOT_UNTRUSTED` | `ROOT_TRUST_VERIFIED` |
| Root 签名/版本/有效期 | 签名、`version`、`not_before/not_after`、按 scope 防回滚锚点全部检查 | `ROOT_TRUST_VERIFIED` |
| 同一快照 | 证明构造与 Runtime 必须引用同一 `(root_id, root_version)`；Host 比较两者 | `HOST_VERIFIED` |
| 撤销/更新/过期 | 当前 Root 版本更新或 scope 被撤销后，旧证明必须拒绝（见 §14.4） | `HOST_VERIFIED` + Root Trust |
| 映射失败 | 任一环节失败 → fail closed，返回专用错误码，不消费预算 | 全层 |

### 14.3 `resource_commit` 规范计算

```text
resource_commit = Fr(DST_RESOURCE, resource_id_utf8)      （提议）
DST_RESOURCE = "OA-RT-RESOURCE-v1"
```

```text
NEEDS_FURTHER_EVIDENCE：固定基线中未找到 resource_commit 的规范前像定义；fixture 直接提供
Fr 值（`auth_scope_chain` 测试构造）。实现阶段必须由 Root 发布方与 Runtime 共同冻结前像，
并在 fixture exporter 中统一生成；在此之前不得宣称 Host 可以独立重算该值。
```

### 14.4 旧证明与旧快照

- 请求必须携带 `root_id + root_version`；Host 比较 Runtime 与证明构造端是否一致。
- `root_version < 当前防回滚锚点` → 拒绝（`STALE_RESOURCE_ROOT`）。
- Root 被撤销或 scope 移除 → 拒绝（`RESOURCE_REVOKED`）。
- 电路不包含 `root_version`，因此**旧证明拒绝完全依赖 Host 与 Root Trust**，不得描述为电路保证。

### 14.5 安全保证矩阵（禁止合并不同命题）

| 安全命题 | 当前保证方 | 状态 |
|---|---|---|
| Root 签名有效 | C1 Host / Root Trust | `ROOT_TRUST_VERIFIED` |
| `root_version` 未回滚 | C1 Host / Root Trust | `ROOT_TRUST_VERIFIED` |
| Root scope 未撤销/未过期 | C1 Host / Root Trust | `ROOT_TRUST_VERIFIED` |
| Credential Scope 包含 `resource_commit` | R_auth 电路（`:973-991`） | `CREDENTIAL_SCOPE_RESOURCE_MEMBERSHIP` / `CIRCUIT_CONSTRAINED` |
| `selected_edge_id` 的选择正确 | Host 配置与匹配规则 | `HOST_VERIFIED` |
| `selected_edge_id` 属于 ResourceEdgeRoot | 当前电路无成员约束（仅 witness 进入 edge binding） | `NEEDS_FURTHER_EVIDENCE`（未证实） |
| Runtime `resource_commit` 与电路输入一致 | Host 重算 + public input 比较 | `IMPLEMENTATION_REQUIRED` |

**关键区分**：

```text
ROOT_TRUST_VERIFIED != RESOURCE_MEMBERSHIP_VERIFIED
```

`resource_edge_root_commit` 受信 **不** 自动证明 Runtime 选择的 `resource_commit` 正确，也不证明
`selected_edge_id` 属于该 Root；必须分别满足"Host 重算一致"与"电路成员约束（当前仅覆盖
Credential Scope 资源集合）"。

### 14.6 C1 CanonicalFr（LE）↔ Runtime Binding Fr（BE）转换

固定基线中 C1 使用 little-endian 的 `CanonicalFr`（`identity.rs:101, 140` 的
`CanonicalFr::from_canonical_le_bytes`），而本契约的 Runtime Binding 使用 32 字节大端。

转换必须**先解析为数值、再按目标协议序列化**，禁止直接反转任意输入字节：

```text
C1 LE bytes (32)
  → CanonicalFr::from_canonical_le_bytes（拒绝 ≥ r）
  → Fr numeric value
  → 32B big-endian 序列化（数值 < r）
  → Runtime BE bytes (32)
```

反向：

```text
Runtime BE bytes (32)
  → 按 BE 解析为 Fr（拒绝 ≥ r）
  → 32B little-endian 序列化
  → C1 CanonicalFr bytes (32)
```

规则：

- 两侧都必须做非规范值拒绝（`≥ r`）；零值与 `r-1` 必须可正确往返；
- 输出恒为 32 字节，不做可变长度编码；
- **不混淆** BLS12-381 Fr 与 Pallas Fp（`e1_encoding.py` 属后者）；不声称跨曲线同构或数值等价；
- `VECTOR_STATUS = NOT_YET_COMPUTED`（需在实现阶段生成 0 / 1 / `r-1` / 随机值 / 往返 / 非规范拒绝
  的跨语言向量）。

---

## 15. 攻击分析（14 项）

| # | 场景 | 当前 | R3 责任层 | 验证方式 | 剩余信任 |
|---|---|---|---|---|---|
| 1 | A 复用 B 的证明 | 否 | 注册表 + `terminal_exec_agent_commit` | 与 A 的注册值不等 → 拒绝 | 注册表 |
| 2 | 跨 operation 重放 | 否 | Host 幂等 + lifecycle | 同 operation 不同 lifecycle → 拒绝 | 存储 |
| 3 | 修改 tool_name | 否 | 映射表 + `arguments_commit` | 重算不等/映射缺失 → 拒绝 | 映射表 |
| 4 | 修改 schema hash | 否 | `arguments_commit` 前像含 schema | 不等 → 拒绝 | 注册表 |
| 5 | 修改 arguments | 否 | `arguments_commit` public input | 不等 → 拒绝 | 无 |
| 6 | 修改 amount/scope | 否 | `requested_cost` + allocation binding | 不等 → 拒绝 | 状态机 |
| 7 | Allocation 状态回滚 | 部分 | 状态根 + Root Trust | 旧状态根 → 拒绝 | 状态机 |
| 8 | 替换 resource root | 部分 | Root Trust | root 不等 → `ROOT_UNTRUSTED` | 发布者密钥 |
| 9 | 跨 Web 请求重放 | 否 | 存储唯一键 | 第二次 → 拒绝/重复 | 存储 |
| 10 | 生命周期标识替换 | 否 | lifecycle + 存储 | 不匹配 → 拒绝 | 存储 |
| 11 | 伪造 Host 绑定记录 | 否（C-1 后为是） | 绑定密钥 | 签名失败 → 拒绝 | KMS/HSM |
| 12 | Hash-to-Field/编码不一致 | 否 | 固定向量测试 | 向量 diff → 阻止发布 | 测试流程 |
| 13 | 证明 Bundle 版本混用 | 否 | `vk_set_id` 白名单 | 未知 vk → 拒绝 | 配置 |
| 14 | Lease/Grant 撤销后使用 | 部分是 | 授权层 + 注册表 | 撤销状态 → 拒绝 | 授权存储 |

所有拒绝路径必须断言：`global_used_count` 不变、`allocation_used_count` 不变、`dispatches` 不变。

---

## 16. I1.3-C 实现检查表（43 项）

| # | 项目 | 状态 |
|---|---|---|
| 1 | Runtime context construction | `IMPLEMENTATION_REQUIRED` |
| 2 | Trusted Agent identity resolution（注册表） | `IMPLEMENTATION_REQUIRED` |
| 3 | Lease/Grant resolution | `ALREADY_EXISTS`（`agent_runtime.py:36-130`） |
| 4 | Tool schema canonicalization | `ALREADY_EXISTS`（`registry.schema_hash`） |
| 5 | Arguments canonicalization | `ALREADY_EXISTS`（`tool_binding.py:46-73`） |
| 6 | Hash-to-Field implementation | `IMPLEMENTATION_REQUIRED` |
| 7 | R_auth public input exposure（方式 A） | `IMPLEMENTATION_REQUIRED` |
| 8 | Groth16 setup / VK migration | `IMPLEMENTATION_REQUIRED` |
| 9 | Rust/Python cross-language vectors | `IMPLEMENTATION_REQUIRED` |
| 10 | Proof Service public input validation | `IMPLEMENTATION_REQUIRED`（白名单扩展） |
| 11 | Cross-proof consistency | `ALREADY_EXISTS`（`host.rs:74-96`） |
| 12 | Runtime commitment recomputation | `IMPLEMENTATION_REQUIRED` |
| 13 | Allocation freshness / rollback | `NEEDS_FURTHER_EVIDENCE`（状态根定义） |
| 14 | Budget admission ordering | `ALREADY_EXISTS`（`agent_runtime.py:105-123`） |
| 15 | Trusted Tool Executor boundary | `ALREADY_EXISTS` |
| 16 | Web E2E | `IMPLEMENTATION_REQUIRED` |
| 17 | Replay/idempotency tests | `IMPLEMENTATION_REQUIRED` |
| 18 | Audit record verification | `IMPLEMENTATION_REQUIRED` |
| 19 | `call_commit` 编码跨语言测试向量 | `IMPLEMENTATION_REQUIRED` |
| 20 | 四个子承诺跨语言一致性 | `IMPLEMENTATION_REQUIRED` |
| 21 | `RuntimeBindingRecordV1` 签名测试 | `IMPLEMENTATION_REQUIRED` |
| 22 | `operation_id` 幂等冲突测试 | `IMPLEMENTATION_REQUIRED` |
| 23 | 并发重复请求测试（`BEGIN IMMEDIATE`） | `IMPLEMENTATION_REQUIRED` |
| 24 | 崩溃恢复与重试测试 | `IMPLEMENTATION_REQUIRED` |
| 25 | `amount` / `requested_cost` 不一致拒绝测试 | `IMPLEMENTATION_REQUIRED` |
| 26 | Resource Root 过期拒绝测试 | `IMPLEMENTATION_REQUIRED` |
| 27 | Resource Membership 不匹配拒绝测试 | `IMPLEMENTATION_REQUIRED` |
| 28 | `selected_edge_id` 与 `resource_commit` 不一致拒绝测试 | `IMPLEMENTATION_REQUIRED` |
| 29 | 旧 Resource Snapshot 重放拒绝测试 | `IMPLEMENTATION_REQUIRED` |
| 30 | `RuntimeBindingRecordV1` 完整 TLV 编码 | `IMPLEMENTATION_REQUIRED` |
| 31 | Ed25519 签名输入字节一致性 | `IMPLEMENTATION_REQUIRED` |
| 32 | Python/Rust 签名互操作 | `IMPLEMENTATION_REQUIRED` |
| 33 | 幂等状态机实现 | `IMPLEMENTATION_REQUIRED` |
| 34 | 崩溃恢复与人工核对（`RECONCILIATION_REQUIRED`） | `IMPLEMENTATION_REQUIRED` |
| 35 | 预算预留、释放与重复消费保护 | `IMPLEMENTATION_REQUIRED` |
| 36 | 外部副作用不确定状态处理 | `IMPLEMENTATION_REQUIRED` |
| 37 | `selected_edge_id` Host 验证 | `IMPLEMENTATION_REQUIRED` |
| 38 | Credential Scope 资源成员关系 | `ALREADY_EXISTS`（`circuit.rs:973-991`） |
| 39 | ResourceEdgeRoot Trust | `ALREADY_EXISTS`（C1 `verifier_adapter.rs:24-140`） |
| 40 | C1 CanonicalFr(LE) ↔ Runtime Fr(BE) 转换 | `IMPLEMENTATION_REQUIRED` |
| 41 | Fr 非规范编码拒绝（`≥r`） | `IMPLEMENTATION_REQUIRED` |
| 42 | 预算释放幂等（`RELEASED` 为预留记录状态，非 Execution 状态） | `IMPLEMENTATION_REQUIRED` |
| 43 | `PENDING` 提交前/后崩溃边界 | `IMPLEMENTATION_REQUIRED` |

---

## 17. 未决问题

| 编号 | 问题 | 类型 | 获取方法 |
|---|---|---|---|
| O1 | 身份关系 | **CLOSED** | 见 §4.2 |
| O2 | `amount == requested_cost` | **CLOSED（强制规则）** | §13.6；禁止隐式换算 |
| O3 | `allocation_state_root_commit` 前像 | `NEEDS_FURTHER_EVIDENCE` | 阅读分配状态机与 `B2-3-0` |
| O4 | `tool_name → (op,target)` 映射表 | `OPEN_CONTRACT` | 产品/授权域确认工具集合 |
| O5 | RFC 9380 实例向量 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 实现阶段参考实现交叉验证 |
| O6 | `arguments_commit` 在 fixture 中的既有前像 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 阅读 fixture exporter |
| O7 | midnight Fr 与 ark Fr 字节一致性 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 跨实现向量测试 |
| O8 | 性能影响 | `NEEDS_FURTHER_EVIDENCE` | 实验环境 benchmark |
| O9 | `resource_commit` 的规范前像 | `NEEDS_FURTHER_EVIDENCE` | §14.3；Root 发布方与 Runtime 共同冻结 |
| O10 | `scope_id → scope` 的可信配置来源 | `NEEDS_FURTHER_EVIDENCE` | 部署配置与 Root 记录的对应关系 |
| O11 | `selected_edge_id ∈ ResourceEdgeRoot` 的成员约束 | `NEEDS_FURTHER_EVIDENCE` | 当前电路仅作为 witness（`circuit.rs:1068`），无成员约束；需电路扩展或接受 Host-only |
| O12 | C1 `CanonicalFr` 解析器与 Runtime BE 的跨语言一致性 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 实现阶段生成 0/1/`r-1`/随机/往返/非规范拒绝向量 |

---

## 18. 后续授权清单

| 授权项 | 内容 |
|---|---|
| AUTH-C1 | `RuntimeBindingRecordV1` 生成/签名（§9.7）+ `UNIQUE(operation_id)` 幂等存储 + fail-closed 测试 |
| AUTH-C2-ENC | `runtime_binding_encoding`（RFC 9380 实例、TLV、Fr 序列化、跨语言向量） |
| AUTH-C2-PI | R_auth 方式 A 暴露字段；重建 VK；wire/fixture 更新 |
| AUTH-C2-REG | Agent 身份注册表（subject→Fr、key_epoch、撤销） |
| AUTH-C2-RES | Resource 映射实现与 Root 快照一致性（§14）；`resource_commit` 前像冻结 |
| AUTH-C2-RT | Runtime gate 接入与重算比较（含 amount 三处一致） |
| AUTH-C2-WEB | Proof Service 白名单与 Web API schema |
| AUTH-C2-FULL | 仅当需要任意工具：扩展 op/target 语义 |

---

## 19. 自检

- 仅修改本文档；未改源码、电路、witness、public inputs、VK、fixture、Web API。
- O1 结论来自对 `circuit.rs:747-756, 864-895, 914` 与 `native.rs:462-491` 的实际阅读，已纠正
  R1 的"未发现约束"表述。
- Hash-to-Field 偏置计算已修正；旧方案标记为 `DEPRECATED_UNSAFE_FOR_UNIFORM_HASH_TO_FIELD`。
- 未伪造 test vector（`VECTOR_STATUS = NOT_YET_COMPUTED`）。
- 未把 Host 签名记录描述为电路证明。
- R3.1：`RuntimeBindingRecordV1` 使用独立 tag 表；签名输入排除 `signature`，公钥经注册表按
  `binding_key_id + key_epoch` 选择并检查撤销/有效期。
- R3.1：幂等状态机与崩溃矩阵区分本地事务、预算预留、工具执行、外部副作用、结果持久化五层，
  明确 **不声称** exactly-once。
- R3.1：`selected_edge_id` 仅为 witness（`circuit.rs:1068`），**不**宣称电路证明其属于 ResourceEdgeRoot；
  `ROOT_TRUST_VERIFIED` 与 `CREDENTIAL_SCOPE_RESOURCE_MEMBERSHIP` 分开表述。
- R3.1：C1 `CanonicalFr` 为 little-endian（`identity.rs:101, 140`），与 Runtime BE 的转换必须
  "先解析数值再按目标规范序列化"，两侧均拒绝 `≥ r`。
- R3.2：SIG_DOMAIN 为 24 字节（含 NUL）；签名输入仍排除 tag `0x0C`。
- R3.2：幂等重试按状态分流；只有 `SUCCEEDED`/`FAILED` 返回最终结果，中间态返回
  `IN_PROGRESS`/`RECOVERY_REQUIRED`，且恢复时重新检查 Root/撤销/有效期。
- R3.2：`RELEASED` 明确为预算预留记录状态，不是 Execution 状态；跨库释放不宣称原子性。
- R3.2：确定性失败与副作用不确定分开；`EXACTLY_ONCE_CLAIM = NOT_CLAIMED`。
- R3.2.1：`PROOF_VERIFIED` 与 `BUDGET_RESERVED` 的重试/迁移在 §13.5.1a 与 §13.5.1b 中语义一致；
  复用历史验证结果不得绕过当前信任检查；释放不确定时进入 `RECONCILIATION_REQUIRED`。
