# I1.3-B-DESIGN-001-R2 — Runtime ↔ ZKP Binding Contract（最终修订）

- 状态：设计稿 R2（冻结候选），未实现、未修改任何电路、源码或测试
- 当前基线提交：`6cd7c33e8d34a42e15fa1accfee17e06ac96edbd`
- 原固定父提交：`20052debf32bac62f2456c9ae29254e7df2fa902`
- Publish root HEAD：`84fbb342910015acfdc2d293c4f6b5e37a3995a2`

R2 相对 R1 的实质变化：

1. 废弃 `SHA-256 mod r` 并给出正确的偏置计算（20.8% / 79.2% 双/三原像）。
2. **O1 关闭**：`selected_exec_agent` 与 terminal credential 的一致性由选择器乘积累加约束，且有连续
   active 前缀唯一性；此前"未发现等式"是审计遗漏，不是电路缺口。
3. 补全 `arguments_commit` 从 Runtime JSON 到 Fr 的完整生成契约（复用现有
   `python-canonical-json-v1`）。
4. 补全 `call_commit` 的 TLV 编码、字段、用途与"不是公开输入"的边界。
5. 明确 A-min 的零新增约束实现方式：把 `new_witness` 改为 `new_input`，而不是新增 public input
   再做 `enforce_equal`（后者会新增约束）。
6. 增加 18 项 I1.3-C 实现检查表与迁移清单。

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
- `amount` 与 `requested_cost` 的契约：建议强制 `amount == requested_cost`，否则拒绝；这是
  Host 语义（待批准，`OPEN_CONTRACT`）。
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
terminal_requested_cost   == amount                       （OPEN_CONTRACT）
terminal_exec_agent_commit == registry(agent_subject, key_epoch)
terminal_resource_commit  == config(resource_root_id, scope_id)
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

### 9.2 字段与编码

| 顺序 | 字段 | 编码 |
|---|---|---|
| 1 | `schema_version` | `u8 = 1` |
| 2 | `identity_commit` | 32B 大端 Fr |
| 3 | `operation_commit` | 32B 大端 Fr |
| 4 | `allocation_binding_commit` | 32B 大端 Fr |
| 5 | `lifecycle_commit` | 32B 大端 Fr |

编码为固定顺序 TLV：

```text
tag(u8) ‖ len(u16BE) ‖ value
```

tag 严格升序、不可重复、不可缺失；未知 tag/零长度/尾随字节 → 拒绝。

### 9.3 子承诺

```text
identity_commit   = Fr(DST_IDENTITY,  TLV(agent_subject, key_epoch u64BE))
operation_commit  = Fr(DST_OPERATION, TLV(lease_id, grant_id, operation_id,
                                          tool_name, schema_hash[32], arguments_digest[32]))
allocation_binding_commit = Fr(DST_ALLOCATION,
                               resource_root_commit[32] ‖ allocation_state_root_commit[32]
                               ‖ scope_commit[32] ‖ amount u64BE)
lifecycle_commit  = Fr(DST_LIFECYCLE, lifecycle_id[16])
```

### 9.4 使用边界

| 问题 | 答案 |
|---|---|
| 由谁计算 | Host / Runtime（Python），证明生成端不计算 |
| 是否进入 proof public input | **否**（A-min 使用 §7.2 的扁平字段） |
| 是否进入签名记录 | 是（C-1 的 `RuntimeBindingRecordV1.call_commit`） |
| 是否进入幂等键 | 是（`UNIQUE(operation_id, call_commit)`） |
| C-1 / C-2 是否同一规范 | 是；C-2 仅把其中部分字段以 public input 暴露 |
| `operation_id`/`lease_id`/`grant_id` 是否分别纳入 | 通过 `operation_commit` 纳入，不单独暴露 |
| 是否等同密码学绑定 | **否**；`call_commit` 是 Host 承诺，只有被电路使用的字段才具备电路保证 |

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
- 存储：`UNIQUE(operation_id, call_commit)`；`lifecycle_commit` 一次性；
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
- 重试幂等：`operation_id + call_commit`；已接受结果复用。

---

## 14. 攻击分析（14 项）

| # | 场景 | 当前 | R2 责任层 | 验证方式 | 剩余信任 |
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

## 15. I1.3-C 实现检查表（18 项）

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

---

## 16. 未决问题

| 编号 | 问题 | 类型 | 获取方法 |
|---|---|---|---|
| O1 | 身份关系 | **CLOSED** | 见 §4.2 |
| O2 | `amount == requested_cost` | `OPEN_CONTRACT` | 与 Coordinator/分配状态机所有者确认 |
| O3 | `allocation_state_root_commit` 前像 | `NEEDS_FURTHER_EVIDENCE` | 阅读分配状态机与 `B2-3-0` |
| O4 | `tool_name → (op,target)` 映射表 | `OPEN_CONTRACT` | 产品/授权域确认工具集合 |
| O5 | RFC 9380 实例向量 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 实现阶段参考实现交叉验证 |
| O6 | `arguments_commit` 在 fixture 中的既有前像 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 阅读 fixture exporter |
| O7 | midnight Fr 与 ark Fr 字节一致性 | `NEEDS_IMPLEMENTATION_CONFIRMATION` | 跨实现向量测试 |
| O8 | 性能影响 | `NEEDS_FURTHER_EVIDENCE` | 实验环境 benchmark |

---

## 17. 后续授权清单

| 授权项 | 内容 |
|---|---|
| AUTH-C1 | `RuntimeBindingRecordV1` + 幂等存储 + fail-closed 测试 |
| AUTH-C2-ENC | `runtime_binding_encoding`（RFC 9380 实例、Fr 序列化、向量） |
| AUTH-C2-PI | R_auth 方式 A 暴露字段；重建 VK；wire/fixture 更新 |
| AUTH-C2-REG | Agent 身份注册表（subject→Fr、key_epoch、撤销） |
| AUTH-C2-RT | Runtime gate 接入与重算比较 |
| AUTH-C2-WEB | Proof Service 白名单与 Web API schema |
| AUTH-C2-FULL | 仅当需要任意工具：扩展 op/target 语义 |

---

## 18. 自检

- 仅修改本文档；未改源码、电路、witness、public inputs、VK、fixture、Web API。
- O1 结论来自对 `circuit.rs:747-756, 864-895, 914` 与 `native.rs:462-491` 的实际阅读，已纠正
  R1 的"未发现约束"表述。
- Hash-to-Field 偏置计算已修正；旧方案标记为 `DEPRECATED_UNSAFE_FOR_UNIFORM_HASH_TO_FIELD`。
- 未伪造 test vector（`VECTOR_STATUS = NOT_YET_COMPUTED`）。
- 未把 Host 签名记录描述为电路证明。
