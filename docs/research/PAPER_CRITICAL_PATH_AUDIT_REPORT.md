# PAPER_CRITICAL_PATH_AUDIT_REPORT

任务：第一篇论文核心调用路径审查（READ-ONLY）
基线：A3-A1 `8a8842978d5bb27caf1ef508f3f14c643596f4d1`
审查日期：2026-12-08

---

## 1. Baseline Evidence

| 项 | 结果 | 状态 |
|---|---|---|
| 审查分支 | `i1-3-c-impl-004-004-a3-a1-resource-root-commitment-v2` | VERIFIED |
| HEAD | `8a8842978d5bb27caf1ef508f3f14c643596f4d1` | VERIFIED |
| 工作区 | `git status --porcelain` 为空 | VERIFIED |
| Publish Root HEAD | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`，clean | VERIFIED |
| 写操作 | 本任务未创建 worktree/分支/提交，未修改仓库文件 | VERIFIED |

说明：本报告写在主工作目录 `d:\Trace Data`，不属于仓库文件修改。

---

## 2. Actual Invocation Path

### 2.1 路径一：HTTP Proof 验证（Web）

```text
POST /proofs/verify
  -> web/server.py:515  _verify_proof(request_id)
  -> web/server.py:215  validate_proof_verify_request(payload)
  -> web/server.py:216  verify_with_runner(gateway.proof_runner, payload, request_id)
  -> web/proof_service.py:199-221  runner.verify(payload, request_id)
  -> web/proof_cli.py:374  ProofCliRunner.verify(...)  -> 外部 proof CLI 子进程
```

- 真实密码学验证只发生在外部 CLI；若未配置 `proof_runner`，服务无法完成验证（`proof_service.py:174-196` 返回 `None`）。
- `validate_proof_verify_request` 只校验请求形状与 17 个 R_auth 字段的存在/类型（`proof_service.py:149-171`）。
- **没有**从 `resource_edge_root_id` 解析 C1 RootRecord、没有调用 TrustAdapter、没有比对 PI13。
- 状态：HTTP 路径 IMPLEMENTED；Root 信任绑定 NOT_IMPLEMENTED。

### 2.2 路径二：Runtime 工具调用（AgentToolRuntime）

```text
AgentToolRuntime.run_tool_call(...)            src/online_budget/agent_runtime.py:224
  -> ToolCallBinding 构造
  -> RuntimeProofGate.enforce(...)             src/online_budget/agent_runtime.py:100-184
  -> executor.authorize / budget admission
  -> tool dispatch
```

- `proof_gate` 为强制参数（`agent_runtime.py:187,200`），缺失即构造失败。
- 调用顺序正确：Gate 在预算与执行之前。
- **没有任何 `src/` 模块导入 `AgentToolRuntime`**（grep `from .agent_runtime` 无结果）；只有测试构造它（`tests/test_d10_tool_execution.py`、`tests/test_runtime_proof_gate.py`、`tests/test_b1_2_agent_allocation_admission.py`）。
- 状态：组件 IMPLEMENTED + 测试覆盖；生产接线 NOT_VERIFIED / 未接通 HTTP 路径。

### 2.3 路径三：C1 / O9 投影

```text
resource_root_projection.project_resource_root(...)   src/online_budget/resource_root_projection.py:168
  -> subprocess 调用 root_projection_cli
  -> Rust C1 TrustAdapter::verify_root_record           experiments/.../c1.../verifier_adapter.rs:130-171
  -> 返回 resource_edge_root_le + 三个版本
```

- 只有测试调用 `project_resource_root`；无 src 生产消费者。
- `resource_root_commit_v2`（A3-A1）只在 `tests/test_runtime_commitments.py` 被调用，`src/` 无调用方。
- 状态：C1 验证 IMPLEMENTED；V2 承诺 IMPLEMENTED；两者与 Runtime/Web 的连接 NOT_IMPLEMENTED。

---

## 3. AllocationBinding Consumption Analysis

| 层级 | 证据 | 结论 |
|---|---|---|
| 字段存在 | `runtime_binding.py:90-98`（`allocation_binding_commit` 字段） | 存在（VERIFIED） |
| 被序列化 | `runtime_binding.py:207-209`（tag `0x07`） | 会编码（VERIFIED） |
| 被签名 | `runtime_binding.py:226-229,308-331` | 会签名（VERIFIED） |
| 被传递 | `decode_runtime_binding_record` 可解析 | 可传递（VERIFIED） |
| 被消费 | grep `allocation_binding_commit`：仅 `runtime_binding.py` 自身 + 测试 | 无业务消费者（NOT_IMPLEMENTED） |
| 被验证 | `AgentToolRuntime` / `RuntimeProofGate` 不读取该字段 | 未验证（VERIFIED 缺失） |
| 影响授权决策 | 预算/工具执行路径不读取 `RuntimeBindingRecordV1` | 不影响（VERIFIED） |
| 内部承诺生成 | 无 `AllocationBindingCommit` 编码器；A3-A2 已 BLOCKED | NOT_IMPLEMENTED |

补充事实：
- `RuntimeBindingRecordV1` 无生产构造方，仅测试（`tests/test_runtime_binding.py`）。
- 预算收据（E1）绑定的是字符串 `resource_root_id`，不是任何 commitment：`src/online_budget/e1_runtime.py:307-324`；测试 `tests/test_e1_runtime.py:1214-1217` 只验证 `resource_root_id` 字符串不一致。
- 结论：AllocationBinding 当前既不提供安全能力，也不是现有验证的依赖。第一论文若不做“预算/分配经济性”声明，不需要它。

---

## 4. Root / Runtime / PI13 Binding Analysis

| 问题 | 结论 | 证据 | 状态 |
|---|---|---|---|
| Q1 V2 承诺输入来源 | C1 `VerifiedRootRecord.resource_edge_root` + `mapping_version/map_epoch/ledger_state_version`，经 O9 投影 | `projection.rs:70-93`、`resource_root_projection.py:168`、`runtime_commitments.py` V2 | VERIFIED |
| Q2 C1 `root_commitment` 依据 | Poseidon(domain, schema, resource_edge_root, allocation_state_commit, mapping_version, map_epoch, ledger_state_version, publisher_commitment) | `record.rs:326-337`、`native.rs:636-654` | VERIFIED |
| Q3 PI13 产生/传递 | Host `public_inputs_native` 生成 17 项中的第 13 项；电路重算并 `enforce_equal` | `native.rs:335-356`、`circuit.rs:1241-1255` | VERIFIED |
| Q4 Proof Gate 是否检查 PI13 | 否；只检查 PI14-17（arguments/requested_cost/exec_agent/terminal_resource） | `agent_runtime.py:100-184` | VERIFIED（缺口） |
| Q5 Runtime 是否校验 V2 与 PI13 同源 | 否；V2 无消费者；Web 不解析 `resource_edge_root_id`；无任何代码把三者关联 | grep 全仓 + `proof_service.py:149-171` | VERIFIED（缺口） |
| Q6 缺口位置 | ① Web 入口（root_id→C1 记录→PI13 一致性）；② Runtime Gate（PI13 检查）；③ 投影结果→Runtime 传递 | 上述文件 | VERIFIED |

重要区分（VERIFIED）：
- C1 `root_commitment` = Poseidon，且等于 PI13；
- A3-A1 `resource_root_commit_v2` = RFC9380 XMD，输入为 root+3 版本；
- 两者**不可数值比较**，只能通过“同一份 `VerifiedRootRecord`（root_id → 记录 → root_commitment → PI13）”建立一致性。
- `terminal_resource_commit` = `P2_5_1_ID_V1` 标识符承诺，与 Root 无关。

---

## 5. Security Gap Analysis

| 攻击 | 当前是否能防 | 证据/原因 |
|---|---|---|
| Root 替换（换成攻击者 Root） | **否（HTTP 路径）** | `resource_edge_root_id` 仅 UUID 校验；无服务端 RootRegistry 解析；PI13 完全由调用方提供 |
| Root 版本错配 | **部分（仅 C1 内部）** | C1 freshness 能拒绝回退，但 Web/Runtime 路径不调用 C1；PI13 若不与可信记录比对则无法发现 |
| 旧 Root 回滚 | **部分（仅 C1 + Anchor）** | `freshness.rs` 要求版本单调；但 proof 请求不经过该链路 |
| PI13 与 Runtime Root 不一致 | **否** | Gate 不检查 PI13；Runtime 无 V2 消费者 |
| 非法授权请求 | **是（电路层）** | R_auth/B318/O2 Groth16 验证（外部 CLI） |
| 证明与实际调用上下文不一致 | **部分** | Gate 检查 arguments/cost/agent/resource_id 四个 PI；不检查 `call_commit`/`allocation_binding_commit`；`RuntimeBindingRecordV1` 未被消费 |

结论：当前系统的密码学授权验证是真实的，但“可信 Root ↔ 授权请求”的绑定在服务路径上是断开的。

---

## 6. A/B/C Architecture Comparison

| 维度 | A 现有实现 | B 最小 Root 一致性绑定 | C 完整 AllocationBinding |
|---|---|---|---|
| 安全属性 | 授权证明有效；Root 身份不受服务端约束 | 授权证明 + 服务端可信 Root 与 PI13 一致 | B + 预算/Scope/状态绑定 |
| 实现依赖 | 已有 C1/O9、V2、R_auth、Gate | 复用已有 C1 CLI/O9 + 17 PI 校验；新增 root 解析与 PI13 比对 | B + Scope 4D 冻结 + Coordinator Snapshot + O3/O10 |
| 未实现组件 | Root 信任接线 | 服务端 RootRegistry/Anchor 接入、PI13 比对、Gate 扩展 | AllocationBinding 编码、Scope、Snapshot、信任根 |
| 能否支撑第一篇 | **否**（核心声明缺证据） | **能**（可支撑 Root 绑定与一致性攻击测试） | 能，但超出论文核心且被协议阻塞 |
| 额外协议设计 | 无 | 低（复用现有定义） | 高（多个 OPEN_DECISION/BLOCKED） |

---

## 7. Minimum Paper-Critical Implementation Scope（方案 B）

1. **服务端 Root 解析**：`proof_service` 在验证前用 `resource_edge_root_id` 通过 C1/O9（已有 CLI）取得可信 `root_commitment`（= 期望 PI13）与 `resource_edge_root`。
2. **PI13 一致性检查**：比较期望 PI13 与 `r_auth_public_inputs.resource_edge_root_commit`，不一致 → `ROOT_UNTRUSTED`/`PI_MISMATCH`，不得进入验证结论。
3. **Runtime Gate 扩展**：`RuntimeProofGate` 增加 `resource_edge_root_commit` 检查，输入为服务端可信值（不是调用方声明）。
4. **V2 承诺的可验证使用**：若论文要主张 A3-A1，需在 admission 时由服务端从同一 VerifiedRootRecord 重算 V2，并将其写入签名绑定记录或被 Gate 比对；否则 V2 只是未被消费的原语。
5. 以上均不需要 AllocationBinding/Scope/Snapshot。

---

## 8. Required Security Tests

| 测试 | 现状 | 需要 |
|---|---|---|
| Root 替换（root_id 指向攻击者记录） | 无 | 新增（B） |
| Root 版本错配（PI13 版本字段不符） | C1 有 freshness 单测；服务路径无 | 新增（B） |
| 旧 Root 回滚 | C1 有 `project_freshness_rollback_fails_closed` | 服务路径 E2E（B） |
| PI13 与 Runtime Root 不一致 | 无 | 新增（B） |
| 非法授权请求 | R_auth/B318 已有 | 保持 |
| 证明与调用上下文不一致 | Gate 有 4 字段测试 | 增加 root 字段与 binding record（B） |
| AllocationBinding 缺失是否影响验证 | 当前不影响 | 需在论文中明示“不覆盖预算绑定” |

---

## 9. Explicitly Deferred Work

- A3-A2 AllocationBindingCommit（前像/Scope/State 三项协议未闭合）。
- B.3.3 四维 Scope 冻结与 O10 Scope 映射。
- Coordinator Certified Snapshot（O3，信任根未定义）。
- A3-A3 Proof Gate Root 一致性的完整实现（本报告只界定范围）。
- Web 17 PI Schema 与 DATA_MODEL 13 字段的文档对齐（现存不一致，属后续）。

---

## 10. Final Recommendation

第一篇论文的核心主张是“可信资源 Root 与零知识授权请求的绑定”。当前代码具备：
- 真实的 C1 Root 信任验证（Rust）；
- 真实的 R_auth/B318/O2 证明验证（外部 CLI）；
- 可用的 A3-A1 V2 承诺原语。

但缺少将三者连起来的**服务端一致性检查**：`root_id` 未被解析、PI13 未被比对、V2 未被消费、Gate 不检查 Root。AllocationBinding 与 Scope/Snapshot 不是该缺口的最小修复，且当前被协议问题阻塞。

因此：

```text
DECISION = B. MINIMAL_ROOT_BINDING_REQUIRED
```

理由：方案 A 无法支撑论文的 Root 绑定声明；方案 C 超出论文核心且依赖未冻结协议；方案 B 可复用现有 C1/O9/V2/PI 定义，以最小改动建立“同一份 VerifiedRootRecord → root_commitment → PI13 → Runtime Gate”的可验证一致性，并支撑 Root 替换、版本错配、回滚、PI13 不一致等攻击测试。

---

```text
PAPER_CRITICAL_PATH_AUDIT = READY_FOR_INDEPENDENT_REVIEW
```
