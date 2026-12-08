# PAPER_M1_RUNTIME_ROOT_CONTEXT_AUDIT_REPORT

任务：Runtime Root Context Binding Audit（READ-ONLY）
基线：`8a8842978d5bb27caf1ef508f3f14c643596f4d1`
审查日期：2026-12-08

---

## 1. Baseline Evidence

| 项 | 结果 | 状态 |
|---|---|---|
| 仓库 | `kaikai-cao/online-agent-budget-lab` | VERIFIED_SOURCE |
| 审查 HEAD | `8a8842978d5bb27caf1ef508f3f14c643596f4d1` | VERIFIED_SOURCE |
| 工作区 | `git status --porcelain` 为空 | VERIFIED_SOURCE |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` | VERIFIED_SOURCE |
| 本任务写操作 | 无（未创建 worktree/分支/提交） | VERIFIED_SOURCE |

**对上一份报告的更正**：`PAPER_CRITICAL_PATH_AUDIT_REPORT.md` 中“Web 路径未做 Root 解析/PI13 比对”的结论**不准确**。经追踪 Rust CLI，HTTP → Proof CLI → `RootRecordDirectory` → C1 TrustAdapter → PI13 比对链路是存在的（见 §3）。Python 层不直接调用 TrustAdapter 不等于 HTTP 链路没有 Root Trust。

---

## 2. 完整调用链（VERIFIED_SOURCE）

### 2.1 Proof 验证链（已接通）

```text
POST /proofs/verify
  web/server.py:211  _verify_proof
    - runner 为 None -> ProofRuntimeFailure（503，fail-closed）
  web/server.py:215  validate_proof_verify_request   （17 PI 形状校验）
  web/server.py:216  verify_with_runner
  web/proof_service.py:199-221
  web/proof_cli.py:374  ProofCliRunner.verify -> 子进程 CLI（带超时/config/state/signer pin）
  experiments/p2_5_1_web_proof_adapter/src/main.rs    CLI 入口
  experiments/p2_5_1_web_proof_adapter/src/lib.rs:156-169
      RootId::new(payload.resource_edge_root_id)
      root_adapter.verify_three_proof_with_root_id(bundle, root_id)
  experiments/.../c1.../verifier_adapter.rs:130-171
      C1 TrustAdapter：记录签名 + root_commitment 重算 + identity binding + freshness
  experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:244-260
      Groth16 三方验证 + PI13 比对：
      R_auth.PI[12] != trusted_resource_edge_root_commit -> UntrustedResourceEdgeRootCommitment
```

### 2.2 Runtime 工具链（未接通）

```text
AgentToolRuntime.run_tool_call            src/online_budget/agent_runtime.py:224
  -> RuntimeProofGate.enforce             :128-184（4 个 terminal 字段 + verifier）
  -> E1 budget admission                  :305（只用 allocation.resource_root_id 字符串）
  -> executor.prepare_tool_call / execute
```

- `RuntimeProofGate` 为强制构造参数（`:187-210`），Gate 顺序在预算/执行之前。
- **没有任何 `src/` 模块导入 `AgentToolRuntime`**；Web 也不导入。仅测试构造。
- Web 无 `/executions` 实现（`web/server.py:495-496,518-519` → 501）。

---

## 3. 审查 A：Root → PI13 能力确认

| 问题 | 结论 | 证据 | 状态 |
|---|---|---|---|
| A1 Web 能否配置官方 Rust CLI | 能。`load_proof_runner_from_env` 读取 executable/config_dir/state_dir/signer_pubkey，四项齐全才创建 runner | `web/proof_service.py:174-196`；`run_web.py:29` | VERIFIED_SOURCE |
| A2 配置缺失 fail-closed | 缺失 → runner=None；`_verify_proof` 在读取 body 前即返回 `ProofRuntimeFailure`（503） | `web/server.py:211-213` | VERIFIED_SOURCE |
| A3 是否服务端 Root 目录 | 是。CLI config 的 `root_records`/`identity_bindings` 在启动时构建 `RootRecordDirectory` / `RootIdentityBindingDirectory`，重复 RootId 直接拒绝；请求只提供 `resource_edge_root_id` | `config.rs:492-534,536+`；`lib.rs:84,156-163` | VERIFIED_SOURCE |
| A4 是否比较 PI13 | 是。`verify_three_proof_with_root_id` 取 C1 验证后的 `trusted_root_commitment`，与 `R_auth.PI[12]`（第 13 项）比较 | `lib.rs:244-260`；错误文案 `lib.rs:211-213` | VERIFIED_SOURCE |
| A5 测试 | Rust 集成测试存在：合法接受、未知 root 拒绝、publisher/root commitment 不匹配拒绝 | `tests/adapter_boundary.rs:40-49,127,202-233` | VERIFIED_SOURCE（存在）；本审计未执行 → NOT_VERIFIED（执行） |

Python 侧 `tests/test_web_proof_verify.py` 使用 `FakeRunner`（`:47,136`），验证 HTTP 语义映射，不执行真实密码学；真实 Root Trust 的 E2E 证据位于 Rust crate 测试与 CLI。

结论：**C1 Root Trust + R_auth PI13 联合验证已在 Proof 服务链路实现**，且 fail-closed。上一报告的相关否定结论撤回。

---

## 4. 审查 B：Runtime Root 来源与 ID 映射

### 4.1 B1 两种 Root ID

| 项 | `RuntimeAllocationAdmission.resource_root_id` | Proof Bundle `resource_edge_root_id` |
|---|---|---|
| 定义位置 | `agent_runtime.py:27-37`（非空字符串） | 请求 JSON；`config` RootRecordDirectory 的 key |
| 解析方 | 无；仅透传给 E1 预算/收据 | Rust CLI `RootId::new` → `root_directory` 查表 |
| 权威目录 | 无 | 服务端 config `root_records`（启动时加载） |
| 保护 | 仅字符串校验；值由调用方/测试提供 | RootRecord 签名 + C1 重算 + 重复 id 拒绝；config 文件本身无签名（依赖部署完整性） |
| 是否同一业务标识 | **无证据表明相同**；无共享注册表、无交叉校验 | — |

状态：两者是**同名概念、不同权威来源**。映射存储不存在 → NOT_IMPLEMENTED。若允许两者由不同来源决定，存在 Root 替换与跨 Scope 混淆风险。

### 4.2 B2 Runtime 实际 Root

- `run_tool_call` 只把 `allocation.resource_root_id` 传入 E1 预算（`agent_runtime.py:305`）；E1 收据把它当字符串字段存储（`e1_runtime.py:307-324`）。
- `RuntimeProofGate.enforce` 的 trusted 输入只有 `resource_id`、`requested_cost`、`subject_id`、`arguments_digest`（`:156-161`）；**没有 root_id、没有 root commitment、没有 versions**。
- 资源查询/权限判断不使用 Root（executor 只接收 `resource_id` 等参数）。
- Gate 的 `verifier` 可以是 `ProofCliRunner`；若如此，PI13 的 Root 检查发生在 verifier 内部（§3），但 Gate 不校验“本次 admission 的 root_id 与 proof 的 root_id 是同一个”。
- 状态：Runtime 无 Root 一致性绑定 → NOT_IMPLEMENTED。

### 4.3 B3 版本一致性

- C1 的 `mapping_version/map_epoch/ledger_state_version` 进入 `root_commitment`（Poseidon），即 PI13（`record.rs:326-337`）→ Proof 层已绑定版本。
- Runtime 无任何版本字段；E1 收据只含 root id 字符串。
- A3-A1 `resource_root_commit_v2` 已实现但**无消费者**（`runtime_commitments.py`；grep `src/` 无调用）。
- 判断：只要 Runtime 接受“PI13 已由官方 CLI 验证”的 proof 结果，并绑定同一 root_id，即足以保证同一份 Root 状态；**V2 不是最小闭环的必要条件**。V2 仅在需要“离线静态 Root 对象承诺/签名绑定记录”时才有独立价值。

---

## 5. 审查 C：Web 实际执行链路

| 能力 | 状态 | 证据 |
|---|---|---|
| `/health`、`/audit` | 已实现 | `server.py:471-474` |
| `/agents`、`/delegations`、`/tasks`（GET/POST） | 已实现（Web-1A CRUD） | `server.py:477-493,502-510` |
| `/tasks/{id}/authorize` | 未实现（501） | `server.py:511-514` |
| `/proofs/verify` | 已实现，可接官方 CLI | `server.py:515-517`；`proof_service.py:174-196` |
| `/executions` | 未实现（501） | `server.py:495-496,518-519`；`web/README.md:33` |
| AgentToolRuntime 生产调用方 | 无 | 全仓无 `src`/`web` 导入 |
| Web 请求触发真实多 Agent 工具调用 | **无** | 无 `/executions`，无 runtime 接线 |
| Proof Gate 决策/拒绝原因/审计记录展示 | 无（Runtime 决策未持久化到 Web） | 无调用路径 |

结论：Web 是“CRUD + 证明验证服务”，不是“端到端授权执行系统”。Proof 验证是真实的；工具执行是独立的、只能由测试驱动的组件。

---

## 6. 六项攻击测试现状

| # | 攻击 | 当前防御 | 层 | 真实测试 | 缺失 |
|---|---|---|---|---|---|
| 1 | Proof Root A / Runtime Root B | 无 | — | 无 | Runtime 绑定（B） |
| 2 | Proof 旧版本 / Runtime 新版本 | PI13 绑定版本；C1 freshness 拒绝回退 | Proof/C1 | C1 回滚单测存在（非 Web E2E） | Runtime 无版本概念；无 E2E |
| 3 | Root ID 映射替换 | Root 目录启动时固定、重复 id 拒绝 | CLI/config | `config_loader.rs` 类测试存在 | 无 runtime↔proof 映射校验 |
| 4 | 同 ID 内容变化 | RootRecord 签名 + root_commitment 重算 + PI13 | C1/Proof | `adapter_boundary.rs:202-233` | 无 Runtime 侧检查 |
| 5 | PI13 ≠ C1 trusted root | 已拒绝 | Rust CLI | `adapter_boundary.rs:202-233` | 无 HTTP 真实 CLI E2E 记录 |
| 6 | Proof 无效仍消费/执行 | Gate 在预算/执行前强制 enforce；verifier 失败即拒绝 | Runtime | `test_runtime_proof_gate.py`、`test_d10_tool_execution.py` | 无生产调用方，无法端到端验证 |

---

## 7. A3-A1 V2 是否必要

- 不是最小闭环的必要条件：PI13 已把 Root 内容 + 三版本交给电路验证，Proof 层已完成信任判断。
- V2 的独立价值仅在：需要把“静态 Root 对象承诺”写入签名 Runtime Binding 记录/回执，或需要在无 proof 的预算路径中引用 Root 状态。
- 若论文不主张“签名绑定记录中的 Root 对象承诺”，V2 可延后；强行接入会增加一个未被验证消费的字段（当前 `RuntimeBindingRecordV1` 本身也未被消费）。

状态：DESIGN_ONLY（关于 V2 定位的判断）。

---

## 8. 最小实现建议（不实施）

1. **接通执行入口**：实现 `/executions`（或 `/tasks/{id}/authorize`），由服务端可信配置构造 `AgentToolRuntime`，禁止请求方直接提供 gate/admission 身份。
2. **统一 Root 身份**：admission 的 `resource_root_id` 必须由服务端从同一 `RootRecordDirectory` 解析结果派生，与 bundle 的 `resource_edge_root_id` 做**显式相等校验**（同一注册表，不新增映射表）。
3. **Gate 增加 root 一致性**：`RuntimeProofGate` 增加 `resource_edge_root_id` 与 admission root id 的比较；PI13 的密码学校验继续由官方 CLI 完成，不重复实现。
4. **决策可审计**：把 Gate 拒绝原因、proof outcome、root id、PI13 结果落入 Web journal，供论文展示。
5. V2 暂不接入，除非第 4 步需要签名绑定记录。

---

## 9. 明确延后事项

- A3-A2 AllocationBindingCommit（协议未闭合）。
- B.3.3 四维 Scope、O10 Scope 映射。
- Coordinator Certified Snapshot / O3。
- A3-A3 Proof Gate 完整 Root 集成实现。
- V2 接入 Runtime Binding Record。
- OpenAPI/DATA_MODEL 的 13 vs 17 字段文档对齐。

---

## 10. 最终架构决策

事实层面：
- C1 + PI13 的 Root 信任验证**已经实现**（Rust CLI，服务端 Root 目录，fail-closed）。
- Runtime 执行上下文**没有**与该 Root 的绑定，且 Web 到 Runtime **没有**执行链路（`/executions` 501，`AgentToolRuntime` 无生产调用方）。

因此：

```text
PRIMARY DECISION = D. WEB_RUNTIME_PATH_NOT_CONNECTED
```

附属阻塞项：

```text
ATTACHED = C. ROOT_ID_MAPPING_NOT_DEFINED
（admission.resource_root_id 与 bundle.resource_edge_root_id 无共享权威映射）
ATTACHED = B. RUNTIME_ROOT_CONTEXT_BINDING_REQUIRED
（接通后仍需 Gate 做 root id 一致性检查；PI13 校验复用官方 CLI）
```

依赖关系：D 必须先解决（否则无可执行的端到端链路）；接通后 B 是最小安全补充；B 的实现前提是 C 的映射被固定为“同一服务端 Root 目录解析结果”，而不是新建第二套 ID 体系。

论文当前可以诚实主张：**“服务端可信 Root 与 ZK 授权证明的联合验证已实现”**；不能主张：**“端到端多 Agent 工具授权执行已实现”**。

---

```text
PAPER_M1_RUNTIME_ROOT_CONTEXT_AUDIT = READY_FOR_INDEPENDENT_REVIEW
```
