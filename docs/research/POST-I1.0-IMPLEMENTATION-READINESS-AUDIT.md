# POST-I1.0 实现就绪度审计（IMPLEMENTATION READINESS AUDIT）

- 任务 ID：`POST-I1.0-IMPLEMENTATION-READINESS-AUDIT`
- 基线提交：`9d2eaa1390a0adb6b5f30b5978dbd90cd7b8976d`（I1.0 最终独立审查关闭后的基线）
- 审计性质：只读源码 / 测试 / 调用链审计；**未修改任何生产代码、测试、fixture 或冻结协议文档**
- 未启动 I1.1；未授予任何新的协议授权；未进入实现阶段
- 所有结论标注证据等级：`VERIFIED` / `REPORTED` / `IMPLEMENTED` / `PARTIAL` / `NOT IMPLEMENTED` / `NOT INTEGRATED` / `PROPOSED` / `BLOCKED` / `UNKNOWN`

---

## 1. Executive Summary

**核心结论：协议层（I1.0 / D-2）已经闭合，实现层尚未开始 WITNESS_ACK 部分。**

| 判断 | 结果 |
|---|---|
| `IMPLEMENTATION_READINESS` | **NOT_READY** |
| `WITNESS_ACK_DECODER` | `NOT IMPLEMENTED` |
| `STATEFUL_COUNTER` | `NOT IMPLEMENTED` |
| `E2E_VALIDATION` | `NOT IMPLEMENTED`（pipeline 存在但被 WITNESS_ACK 提取阶段永久阻塞，**设计上不可能达到 VALID**） |
| `AGENT_IAM_INTEGRATION` | `NOT INTEGRATED`（IAM 验证管线不被任何运行路径导入） |
| `AGENT_IDENTITY_DELEGATION` | `NOT IMPLEMENTED`（**已有** `subject_id` / `executor_id` / `issuer_id` 等调用级标识且 `subject_id` 受签名保护、跨 grant 校验；但**无** Agent principal 定义、注册/唯一性/生命周期、delegation chain） |
| `ZKP_INTEGRATION` | `NOT INTEGRATED`（存在 Rust Halo2/Groth16 实验栈与 Web proof CLI 适配器，但未绑定 IAM 状态） |
| `NEXT_RECOMMENDED_TASK` | `I1.1-WITNESS-ACK-DECODER-IMPLEMENTATION`（需先完成 G1 前置核对） |

三条最关键的事实：

1. **没有任何 WITNESS_ACK payload 解析代码。** `src/online_budget/` 中 `WITNESS_ACK` 仅作为帧类型常量与"不处理"的说明出现（`iam_ccj.py:60`、`iam_pipeline.py:21-29`、`iam_commit_anchor.py:18` 等）；不存在 envelope / mirror 解析。
2. **`payload_digest` 域仍是单一常量。** `iam_ccj.py:96` 与 `iam_commit_payload.py:24` 都硬编码 `b"IAM2-PAYLOAD-v1\x00"`，没有 `(frame_version, frame_type)` 查表；D2-AUTH-001 的批准**没有**对应实现。
3. **I0.2 pipeline 自述永不可达 VALID。** `iam_pipeline.py:25` 明确 "can never end in `VALID`; that is intentional"，且该模块**仅被自己的测试导入**——没有被 coordinator、Web、E1 runtime 调用。

另一方面，I1.0 九步中**第 3、4、5 步的底层原语是真实实现且有大量测试**（Receipt v2 codec 72 项测试、Trust Root 51 项、key resolution 48 项、semantics 61 项、verifier 23 项）。真正的缺口集中在：

- 第 1 步：WITNESS_ACK 域分派与 payload 提取；
- 第 7–9 步：外层 mirror 字段全部缺失（不存在构造，也不存在比较）；
- 第 10 步（协议外）：counter 状态机、duplicate index、持久化与恢复全部缺失；
- 端到端：IAM 管线未进入任何生产调用链。

---

## 2. Audit Scope & Baseline

| 项 | 值 |
|---|---|
| 仓库（worktree） | `D:/Research/online-agent-budget-lab-post-i1-0-readiness-audit` |
| 固定 parent | `9d2eaa1390a0adb6b5f30b5978dbd90cd7b8976d` |
| 审计对象 | `src/online_budget/`（48 个 .py）、`web/`、`tests/`（48 个测试文件）、`experiments/`（Rust 实验） |
| 排除 | `docs/`、`paper/`、`research/` 中的历史材料（仅用于对照协议状态） |
| 审计方式 | 静态源码阅读 + 全仓 grep + 导入关系分析；**未执行测试**（见 §9 说明） |

---

## 3. Evidence Methodology

- 每条结论附 `文件:行号`。
- "不存在"类结论均注明检索模式与检索范围（`src/online_budget/*.py`、`tests/*.py` 或全仓）。
- 不把"文件存在"当作"能力存在"；不把"测试存在"当作"调用链存在"。
- 导入关系用 `Select-String -Pattern 'import <module>'` 双向核对。
- 未运行 pytest：本任务禁止产生副作用，且运行测试无法改变静态审计结论；测试可执行性单独在 §9 标注为 `UNKNOWN`。

---

## 4. IAM Module Inventory

### 4.1 已实现且有测试的模块

| 模块 | 作用 | 关键实现 | 测试（函数数） | 被谁调用 | 状态 |
|---|---|---|---|---|---|
| `iam_ccj.py` | CCJ 物理帧解析、前缀结构、COMMIT candidate 扫描 | `parse_ccj_bytes` L327；帧类型常量 L59-62；`DOMAIN_PAYLOAD` L96；digest 计算 L396；`scan_commit_candidate` L463 | 28 | `iam_ccj_writer_signature`、`iam_commit_*`、`iam_pipeline` | `IMPLEMENTED` |
| `iam_ccj_writer_signature.py` | Writer 外层帧签名验证（仅此一件事） | 模块头 L1-16；对已解析前缀逐帧验签 | 54 | `iam_pipeline` | `IMPLEMENTED` |
| `iam_witness_receipt.py` | Receipt v2 TLV 编解码（12 字段 + 64B 签名后缀） | `decode_receipt_v2` L293-343；字段表 L63-69（field 3 `external_witness_id`、8 `witness_counter`、9 `commit_record_digest`） | 72 | verifier / verifier/key resolution / semantics / pipeline | `IMPLEMENTED` |
| `iam_witness_receipt_verifier.py` | Witness 内层 Ed25519 验签 | 签名原文 `DOMAIN_WITNESS_RECEIPT_V2 \|\| build_unsigned_bytes` | 23 | key resolution、pipeline | `IMPLEMENTED` |
| `iam_witness_key_resolution.py` | Trust Root snapshot → witness 公钥精确绑定 | `create_verified_trust_root_snapshot`；`external_witness_id → witness_id → witness_key_id` 精确绑定 L330-398 | 48 | pipeline | `IMPLEMENTED` |
| `iam_witness_receipt_semantics.py` | Receipt 与 COMMIT/JD 事实的语义比较（field 9 比较在 L471） | 纯比较原语；**明确不做** counter 比较/更新/SQLite 写入/mirror 比较（L37-61） | 61 | pipeline | `IMPLEMENTED`（原语级） |
| `iam_trust_root.py` / `_keys.py` / `_verifier.py` | Bootstrap anchor + 15 字段 Trust Root 验证 | 固定根、无动态轮换（L1-20） | 51 / 37 / 12 | key resolution、pipeline | `IMPLEMENTED` |
| `iam_commit_payload.py` | COMMIT v1 payload 严格 TLV 解码（13 字段） | `_scan_tlv` L132-187；`decode_commit_payload` L282-305 | 37 | `iam_commit_validation`、pipeline | `IMPLEMENTED`（解码） |
| `iam_joint_decision.py` | JointDecision v1 canonical codec + 双签名验证 | 16 字段 TLV → 14 字段签名原文 → Decider/Actor 双 Ed25519 | 78 | `iam_commit_validation` | `IMPLEMENTED` |
| `iam_commit_validation.py` | Stage B：单帧 COMMIT 语义 + 密码学验证 → 三态 outcome | 绑定 COMMIT 顶层字段与已验证 JD | 32 | `iam_commit_prefix`、pipeline | `IMPLEMENTED` |
| `iam_commit_prefix.py` | Stage C：历史前缀有效性传播 | 输出 `CommitPrefixFact`，不做 anchor/PRECHECK | 21 | `iam_commit_index`、pipeline | `IMPLEMENTED` |
| `iam_commit_index.py` | Stage D：Prefix-Aware ValidatedCommitIndex | 消费 B/C 输出，按序索引；不选 anchor | 41 | `iam_commit_anchor`、pipeline | `IMPLEMENTED` |
| `iam_commit_anchor.py` | Stage E：从索引选择唯一 anchor（candidate） | `select_validated_commit_anchor`；`SELECTED` 仅为候选 | 21 | `iam_pipeline` | `IMPLEMENTED` |
| `iam_pipeline.py` | I0.2 编排：聚合 A–E + Receipt 三步 + WITNESS_ACK 提取 | 阶段常量 L109-119；聚合优先级 L42-50；**WITNESS_ACK 阶段恒为 BLOCKED** L22-25、L288-302 | 24 | **仅测试** | `PARTIAL` + `NOT INTEGRATED` |

### 4.2 明确缺失的模块

| 缺失对象 | 检索证据 | 状态 |
|---|---|---|
| WITNESS_ACK payload / envelope 解析器 | 检索 `WITNESS_ACK|envelope_version|IAM2-WITNESS-ACK-PAYLOAD`：`src/` 命中仅为帧类型常量与"不处理"注释；`auth.py:13` 的 `envelope_version` 属 **Web 请求信封**，非 CCJ | `NOT IMPLEMENTED` |
| 外层 mirror 字段构造与比较（第 7–9 步） | 检索 `external_witness_id|confirmed_record_digest`：仅 Receipt v2 内部字段与语义比较，**无外层解析** | `NOT IMPLEMENTED` |
| `(frame_version, frame_type)` 域分派 | 检索 `DOMAIN_PAYLOAD`：`iam_ccj.py:96`、`iam_commit_payload.py:24` 两个硬编码常量 | `NOT IMPLEMENTED`（D2-AUTH-001 未落地） |
| Witness counter 状态 / duplicate index | 检索 `witness_counter`：只出现在 Receipt 字段与语义结果携带中，无状态存储 | `NOT IMPLEMENTED` |
| SERVING_ADMITTED 处理 | 仅帧类型常量 `FRAME_TYPE_SERVING_ADMITTED = 3`（`iam_ccj.py:61`），无 payload schema | `BLOCKED`（协议未授权） |

---

## 5. I1.0 Nine-Step Implementation Matrix

| # | 协议要求 | 现有实现 | 测试证据 | 真实调用 | 缺失内容 | 状态 |
|---|---|---|---|---|---|---|
| 1 | 帧结构/长度/摘要链/prev/sequence + `payload_digest`（含域选择） | `iam_ccj.parse_ccj_bytes` L327；digest L396（**单域**） | `test_iam_ccj.py`（28） | 是（pipeline / 各 Stage） | WITNESS_ACK 域分派；`(0x0002,2)` 独立域代码；未知映射查表 | `PARTIAL` |
| 2 | Writer 外层帧签名 | `iam_ccj_writer_signature`（冻结签名规则 L11-16） | `test_iam_ccj_writer_signature.py`（54） | 是（pipeline） | 无（若 Writer 公钥来源已定） | `IMPLEMENTED` |
| 3 | Receipt v2 严格解析 | `iam_witness_receipt.decode_receipt_v2` L293 | `test_iam_witness_receipt.py`（72）+ golden fixtures（15） | 是 | 无 | `IMPLEMENTED` |
| 4 | Witness 身份 / Trust Root / 公钥用途 | `iam_trust_root*`、`iam_witness_key_resolution` | 51 / 37 / 12 / 48 | 是 | 无（固定根，无轮换——符合冻结边界） | `IMPLEMENTED` |
| 5 | Witness 内层签名 | `iam_witness_receipt_verifier`（B3） | 23 | 是（经 key resolution） | 无 | `IMPLEMENTED` |
| 6 | field 9 vs 唯一 `ValidatedCommitAnchor` | Stage B–E 全链路存在；semantics 可比较 field 9（L471） | 32 / 21 / 41 / 21 | **否**（pipeline 仅被测试导入；anchor 未接入 ACK） | ACK→anchor 接线；"当前 ACK 前序唯一 anchor"的选择作用域 | `PARTIAL` + `NOT INTEGRATED` |
| 7 | 外层 `confirmed_record_digest` == field 9 | **无外层字段解析** | 无 | 否 | 整步 | `NOT IMPLEMENTED` |
| 8 | 外层 `external_witness_id` == field 3 | 同上（仅 Receipt 内部） | 无 | 否 | 整步 | `NOT IMPLEMENTED` |
| 9 | 外层 `witness_counter` == field 8 | 同上 | 无 | 否 | 整步 + 数值边界 | `NOT IMPLEMENTED` |

**回答"距离完整 stateless validation 还差多少"：**

- 已具备：第 2、3、4、5 步的完整原语（合计 **251 项测试**）。
- 缺口：(a) 第 1 步的帧键域分派（约 1 个常量表 + 1 个 dispatch 函数）；(b) 第 6 步的接线；(c) **第 7–9 步整步缺失**（需要 WITNESS_ACK envelope 解码器才能存在）；(d) 第 1 步 ACK payload digest 依赖解码器提供的 payload 字节。
- 因 (c) 是结构性缺失，**不存在"完成百分比"**：在 decoder 落地前，stateless validation 的 7/9/8/9 三步无输入，不可评估覆盖率。

---

## 6. Counter & Persistence Audit

### 6.1 协议要求 vs 实现

| # | 协议要求（I1.0 §6） | 实现 | 证据 |
|---|---|---|---|
| 1 | `M(witness_id)` 真实实现 | 无 | `witness_counter` 仅存在于 Receipt 字段（`iam_witness_receipt.py:68`）与语义结果携带（`iam_witness_receipt_semantics.py:57`） |
| 2 | counter 持久化 | 无 | 无 witness counter 表；SQLite 仅用于 executor / journal |
| 3 | duplicate index | 无 | 无 `(witness_id, receipt_bytes_digest)` 索引 |
| 4 | index 保存原始 Receipt bytes | 无 | 同上 |
| 5 | EXACT_DUPLICATE 识别 | 无 | 检索 `EXACT_DUPLICATE` / `duplicate_index` / `receipt_bytes_digest`：`src/` 零命中 |
| 6 | ADVANCE / CONFLICT / REPLAY | 无 | 检索 `ADVANCE`：`src/` 零命中 |
| 7 | duplicate 先于 counter 比较 | 不适用 | 无实现 |
| 8 | counter 原子更新 | 无 | 无 |
| 9 | 并发竞争处理 | 部分可复用 | `execution_store.write_transaction` 使用 `BEGIN IMMEDIATE`（L54-76）；`journal_idempotency` 使用 `(operation_id, phase)` 主键 + `BEGIN IMMEDIATE`（L64-97）——**作用域不同**，不能直接复用为 witness counter |
| 10 | 崩溃恢复 | 局部 | `execution_store` L78-138 有重复 `operation_id` 冲突检测与恢复；witness counter 无 |
| 11 | commit outcome unknown 核实 | 局部 | `e1_runtime.py` 头部 L18-30 描述 idempotent `get_operation` 恢复；与 witness counter 无关 |
| 12 | 跨 activation 状态绑定 | 无 | 未找到 activation 概念 |
| 13 | `BEGIN IMMEDIATE` 在目标路径使用 | 否（目标路径不存在） | 仅 `execution_store.py` / `journal_idempotency.py` |
| 14 | 持久化层与协议验证层边界 | 有先例 | `execution_store` 明确"仅适用于确定性本地函数，不覆盖外部 witness/CCJ 状态"（L17-23） |

### 6.2 持久化安全矩阵

| 风险 | 当前实现 | 证据 | 后续必须满足的条件 |
|---|---|---|---|
| 并发重复接受 | 不存在状态机，无风险面也无防护 | 无 counter 代码 | 事务内 duplicate 查询先于 counter 比较；CAS/条件更新；串行化重读 |
| Counter 回退 | 无状态 | 无 | 单调不减约束 + 唯一索引 |
| Duplicate index 丢失 | 无索引 | 无 | 与 counter state 同事务写入；恢复后重建 |
| 崩溃后状态不一致 | 无状态 | 无 | 启动时一致性校验；不一致 → `COMMIT_OUTCOME_UNKNOWN` |
| Commit outcome unknown | 仅 E1 有先例 | `e1_runtime.py` L18-30 | 恢复用持久记录核实，不盲目重写 |
| 跨 activation 重绑定 | 无 | 无 | 需先由协议定义生命周期 |

**结论：I1.0 §6 的 counter / duplicate index 设计在当前基线下 0% 落地，且不存在可复用的 witness 状态存储。** 可复用的只有"SQLite + `BEGIN IMMEDIATE` + 幂等主键"这一工程模式（`execution_store.py`、`journal_idempotency.py`），不是协议实现。

---

## 7. COMMIT & Pipeline Audit

| 问题 | 证据回答 |
|---|---|
| 1. COMMIT v1 状态 | **`PROPOSED`**（D2-AUTH-001 未覆盖；见 I1.0 §19.2 与 R3.2.4） |
| 2. COMMIT decoder 是否存在 | **存在**：`iam_commit_payload.decode_commit_payload` L282-305，严格 TLV、13 字段、canonical tag 顺序 |
| 3. 能否处理真实 CCJ frame | `iam_commit_validation.validate_commit_frame` 接收 Stage A 已解析帧；`iam_ccj.parse_ccj_bytes` 支持 type 1–4 |
| 4. Prefix 能否处理真实历史 | `iam_commit_prefix.validate_commit_prefixes` 消费 Stage B 三态结果，按日志顺序传播 |
| 5. Anchor 已知限制 | `iam_commit_anchor` 只输出 candidate；`FUTURE` / `AMBIGUOUS` / 索引不变量违反 → BLOCKED；`MISSING` → UNKNOWN（见 `iam_pipeline.py` L45-47） |
| 6. I0.2 最终 VALID 可达？ | **不可达且为设计意图**：`iam_pipeline.py:22-25` 明示 WITNESS_ACK 提取阶段恒 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| 7. 仍 UNKNOWN / BLOCKED 的路径 | `WITNESS_ACK_EXTRACTION` 恒 BLOCKED；anchor `MISSING` → UNKNOWN；`SELECTED` 仅为候选 |
| 8. WITNESS_ACK 依赖哪些 COMMIT 能力 | Stage B（`validate_commit_frame`）、Stage C（`validate_commit_prefixes`）、Stage D（`build_prefix_aware_validated_commit_index`）、Stage E（`select_validated_commit_anchor`），以及 `iam_witness_receipt_semantics` 的 field 9 比较 |

**另需注意：pipeline 目前只被 `tests/test_iam_pipeline.py` 导入**（全仓 grep `import iam_pipeline` 仅 1 处测试命中），运行路径中没有调用者。这意味着即使解码器落地，也还需一次"接线"任务。

---

### 7.1 I0.2 现有排序 vs I1.0 九步协议排序

`iam_pipeline.py` 的阶段常量顺序为 `CCJ_PARSE → TRUST_ROOT_SNAPSHOT → WRITER_SIGNATURES → COMMIT_VALIDATION`（L109-112、L127-131），即 **Trust Root snapshot 预验证先于 Writer 外层验签**；而 I1.0 九步中 Step 2 是 Writer 验签、Step 4 才是 Witness 身份 / Trust Root / key resolution。两者**不是同一个顺序**，但也不能未经分析就判定 pipeline 违反协议。

四个必须分开的概念：

| 概念 | 内容 | 在 I0.2 中的位置 | 与 I1.0 的关系 |
|---|---|---|---|
| A. CCJ 物理解析 | frame parsing、长度/结构检查、payload 提取 | `STAGE_CCJ_PARSE` | 对应九步 Step 1 的结构部分（不含域分派） |
| B. Trust Root snapshot 预验证 | snapshot 完整性与可信来源，为后续密钥使用提供前置条件 | `STAGE_TRUST_ROOT_SNAPSHOT` | **是准备步骤**，不等同 Step 4 的 Witness 身份绑定，也不构成任何身份认证结论 |
| C. Writer 外层签名验证 | Writer 身份与 frame 的签名关系 | `STAGE_WRITER_SIGNATURES` | 对应九步 Step 2；不等于 Witness 内层签名（Step 5） |
| D. Witness 身份与 key resolution | `external_witness_id → witness_id → witness_key_id`、key validity、Trust Root 授权范围 | `iam_witness_key_resolution`（独立模块） | 对应九步 Step 4，现仅在单元测试中调用，未接入 ACK 路径 |

边界说明：

1. Trust Root snapshot 预验证**可以**作为 Writer 验签之前的准备步骤；这只是工程排序，不是协议顺序。
2. 该准备步骤**不能**替代 Step 4 的 Witness 身份解析与绑定，也不能被描述为"已完成 Witness 身份验证"。
3. 现有 pipeline **不是**完整的 WITNESS_ACK validation pipeline；由于 decoder 与 mirror extraction 未实现，Step 3–9 不能视为已接入。
4. 不能仅凭 pipeline 内部调用顺序推断九步协议已完成。
5. 现有排序与协议语义是否完全兼容，缺少可执行证据 → 标记 **`NEEDS_IMPLEMENTATION_STAGE_CONFIRMATION`**（不是"已兼容"，也不是"违反协议"）。

---

## 8. Web / Backend / Agent / IAM / ZKP Call Graph

### 8.1 实际存在的调用链

```
web/server.py  WebGatewayServer(ThreadingHTTPServer)  L92-105
  └─ Bearer token + HMAC 校验  L160-167
  └─ web/proof_service.py → proof_cli.py → 外部可执行文件(WEB_PROOF_CLI_EXECUTABLE)
  └─ web/store.py / validation.py / spec/

run_coordinator.py L19-57
  └─ OnlineBudgetCoordinator
      └─ http_api.CoordinatorHTTPServer (loopback only)  L16-35
          └─ GET /health；POST /v1/leases/* /v1/budget/* /v1/allocation/*  L57-81, L135-171
              └─ coordinator 预算 / allocation 方法

run_web.py / agent_runtime.py L55-123
  └─ ToolCallBinding → ExecutorAuthorization → consume_for_grant / consume_with_allocation
      └─ executor / journal_backed_executor / journal_*

e1_runtime.py（E1.4 跨层编排）
  └─ allocation_receipts / executor_authorization / metering / tool_binding
  └─ Halo2 证明：仅 Rust 服务（"Python 永不作为 proof verifier" L16-17）
```

### 8.2 断开的节点

| 层 | 现状 | 状态 |
|---|---|---|
| **IAM 验证管线** | `iam_pipeline` 无运行调用者，仅测试 | `NOT INTEGRATED` |
| **Web ↔ IAM** | Web 只做 Bearer token + proof CLI，不调用 `iam_*` | `NOT INTEGRATED` |
| **Backend ↔ IAM** | Coordinator 管预算/lease，不调用 `iam_ccj` / `iam_witness_*` | `NOT INTEGRATED` |
| **Agent ↔ IAM** | `agent_runtime` 走 budget admission，不走 IAM 配置信任链 | `NOT INTEGRATED` |
| **ZKP ↔ IAM** | Rust 实验栈（158 个 `.rs`，位于 `experiments/*`）与 `web/proof_cli` 均为**独立实验/适配器**；无 IAM public inputs 绑定 | `NOT INTEGRATED` |
| **Receipt/Journal ↔ IAM** | journal 记录执行与分配，不承载 WITNESS_ACK / COMMIT 记录 | `NOT INTEGRATED` |

### 8.3 只有文档 / 只有原型

- 只有文档：WITNESS_ACK envelope、outer mirror、counter 状态机、duplicate index、ServingAdmitted。
- 只有原型：`experiments/agent_iam_zkp*`、`p2_5_1_b3_groth16_spike`、`p2_5_1_web_proof_adapter`（Rust 侧真实，生产未接）。
- 有真实生产路径但与 IAM 无关：预算 / lease / allocation / executor / journal。

### 8.4 后续集成最小路径

`WITNESS_ACK decoder → 九步 stateless → counter 事务 → 在 coordinator 的一次请求路径上调用 iam_pipeline → Web 展示验证结果 → 再把 ZKP 的 public inputs 绑定到 IAM 决策`。

---

### 8.5 身份原语边界：ToolCallBinding / ExecutorAuthorization vs Agent identity / delegation

**回答：当前仓库尚未实现完整、可验证的多 Agent identity + delegation IAM → `AGENT_IDENTITY_DELEGATION = NOT IMPLEMENTED`。**

> 该结论**不是**"仓库没有任何主体标识字段"。仓库已有 `subject_id` / `executor_id` / `issuer_id` 等标识，但它们属于**单次租约/执行授权的调用上下文**，不是稳定 Agent principal，也不构成 delegation 体系。

**已有能力（`VERIFIED`，字段定义 + 签名覆盖 + 调用关系）**：

| 结构 | 实际字段 / 参数 | 是否进入签名 / digest | 定义与消费点 |
|---|---|---|---|
| `OnlineLeaseGrant`（dataclass） | `version`、`issuer_id`、`grant_id`、`lease_id`、`nonce`、`global_budget_id`、`quota_limit`、`issued_at`、`expires_at`、`coordinator_audience`、`allowed_gateway_ids`、**`subject_id`**、`context_digest`、`allowed_tools`、`signature_b64` | **是**：`subject_id` 在 `unsigned_dict()` 中（`grants.py:47-64`，`subject_id` 在 L60），参与 `grant_digest`（L66-67）与签名 | 定义 `grants.py:25-46`；持久化 `coordinator.py:154`（`subject_id TEXT NOT NULL`）、L359-364；透传 `adapter.py:187,398,410` |
| Execution Grant v2（字典 schema） | 必填字段含 `issuer_id`、`grant_id`、`lease_id`、**`subject_id`**、`audience`、`context_digest`、`parent_authorization_digest`、`operation_id` 等 16 项 | **是**：schema 固定字段集合并要求非空（`grants.py:243-251`） | 由 coordinator 签发、executor 校验 |
| 跨结构一致性校验 | `execution["subject_id"] != online.subject_id` → 拒绝 | — | `executor_authorization.py:91-104`（`_validate_shared_grants`；`subject_id` 比对在 L98，同时比对 `issuer_id`、`grant_id`、`lease_id`、`context_digest`、`nonce`、`quota_limit`、时间窗） |
| `ToolCallBinding`（dataclass） | `version`、`operation_id`、`gateway_id`、`coordinator_id`、`global_budget_id`、`lease_id`、`global_lease_grant_digest`、`execution_grant_digest`、`context_digest`、`tool_name`、`tool_schema_hash`、`arguments_digest`、`canonicalization_version`、`executor_id`（**无 `subject_id`**，经两个 grant digest 间接绑定） | — | `tool_binding.py:77-91`；构造 `build_tool_call_binding` L150-153 |
| `ExecutorAuthorization` | `payload` 字典（issuer 私钥签名）；构建参数含 `issuer_id`、`authorization_id`、`gateway_id`、`coordinator_id`、`executor_id`、`executor_public_key`、`tool_name`、`tool_schema_hash`、`issued_at`、`expires_at`、`arguments` | 是（issuer 签名） | `executor_authorization.py:123-124`、L157-170 |

**主体标识的真实语义边界**：

- `subject_id` 是**租约/执行授权范围内的字符串标签**，由 issuer 在签发时写入并受签名保护，executor 侧只校验两个 grant 的 `subject_id` 相等；没有任何注册表、唯一性约束（`leases` 表无 `subject_id` 唯一索引）、生命周期管理、属性/凭证或跨 gateway/coordinator 的身份一致性证明。
- `executor_id` 标识**执行进程/执行器**，不是 Agent；`issuer_id` 标识**签发者**；`gateway_id` / `coordinator_id` 标识服务端组件。
- 因此 `subject_id` **不能**被视为已定义的 Agent principal，`execution.subject_id == online.subject_id` 也**不能**被视为 Agent 身份认证或 delegation 校验。

**明确缺失**：

1. 稳定且独立的 Agent identity（无 `agent_id` / `principal_id` 对象；`subject_id` 未定义为 principal，见上）；
2. Agent 身份注册、唯一性约束、生命周期与跨组件一致性；
3. Agent-to-Agent delegation；
4. delegation chain；
5. 委托 scope 与权限约束（现有 `allowed_tools` 是租约内的工具白名单，不是委托范围）；
6. 可转授权限与撤销机制（`leases.state` 的 `REVOKED` 是租约状态，不是 delegation 撤销）；
7. 多 Agent 身份之间的授权关系；
8. delegation 与 ZKP public inputs 的密码学绑定。

检索说明：`delegation|delegate|agent_id|principal_id|agent_identity` 在 `src/` 仅 1 处英文注释用词；上述缺失结论同时基于结构定义与调用关系，而非仅凭 grep 无命中。

因此：

- 可以把 `OnlineLeaseGrant` / `Execution Grant v2` / `ToolCallBinding` / `ExecutorAuthorization` 作为 **MVP 的工程入口**（复用其 canonicalization、签名、`subject_id` 一致性校验、预算准入）；
- 但**不得**把它们描述为 Agent IAM，也不得据此宣称多 Agent 授权已可用；
- MVP 仍需**设计并实现**完整 Agent identity / delegation 数据模型，并把实际 IAM 决策状态绑定到 ZKP（否则 ZKP 仅证明工具调用摘要，属装饰性证明，见 §13.4）。

---

## 9. Test Coverage Audit

统计方式：`Select-String -Pattern '^\s*def test_'` 逐文件计数，合计 **约 1 246 个测试函数 / 48 个测试文件**（`REPORTED`：计数方法可复核，未实际执行）。

| 类别 | 文件（测试函数数） | 覆盖 | 未覆盖 |
|---|---|---|---|
| Unit / parser | `test_iam_ccj.py`(28)、`test_iam_commit_payload.py`(37)、`test_iam_witness_receipt.py`(72) | 帧解析、TLV、canonical、边界 | WITNESS_ACK payload（无对象） |
| 密码学 | `test_iam_ccj_writer_signature.py`(54)、`test_iam_witness_receipt_verifier.py`(23)、`test_iam_joint_decision.py`(78)、`test_iam_trust_root*.py`(100) | Ed25519 双签、Trust Root、失败路径 | 无 outer-mirror 场景 |
| 语义验证 | `test_iam_witness_receipt_semantics.py`(61)、`test_iam_commit_validation.py`(32) | field 9 绑定、JD 绑定 | ACK 外层绑定 |
| 负例 | 分布在各 IAM 测试（INVALID/UNKNOWN/BLOCKED 三态） | 有 | mirror 篡改（第 7–9 步） |
| 集成 | `test_iam_pipeline.py`(24)、`test_iam_commit_prefix/index/anchor`(83) | Stage A–E 串联 | 无 ACK 提取的真实集成 |
| E2E | **无** | — | 完整 CCJ + ACK + Receipt + counter |
| 持久化/并发 | `test_d10_tool_execution.py`(49)、`test_e1_9_b_idempotency.py`(2)、`test_e1_9_b_recovery.py`(10)、`test_e1_journal.py`(30) | executor/journal 幂等与恢复 | witness counter |
| 恢复 | `test_e1_9_b_recovery.py`(10) | journal 恢复 | counter 恢复 |
| ZKP circuit | `test_web_proof_cli.py`(33)、`test_web_proof_verify.py`(14)、`test_e1_9_c_real_gate.py`(2) | CLI 契约、真实门（需外部可执行） | 与 IAM 状态绑定 |
| Agent/IAM 集成 | `test_b1_2_agent_allocation_admission.py`(8)、`test_executor_authorization.py`(26) | 预算准入 | IAM 配置信任链 |

**需要指出的测试结构性问题：**

1. 只验证 parser、不验证语义：`test_iam_commit_payload.py` 只覆盖解码，不覆盖 `validate_commit_frame` 之后的绑定（后者另测，但两者从不在同一条用例里串起来）。
2. 只验证签名、不验证身份绑定：`test_iam_witness_receipt_verifier.py` 不覆盖 key resolution 的 `external_witness_id` 冲突路径（该路径在 `test_iam_witness_key_resolution.py` 单独测）。
3. 无失败路径缺口：IAM 负例较完整；但 **第 7–9 步没有任何测试**（无实现）。
4. fixture 依赖：`test_iam_witness_receipt_golden_fixtures.py`(15) 中 golden 向量为**单元级**固定字节，不是端到端 CCJ 流。
5. 无 E2E：不存在"真实 CCJ 文件 → 完整九步 → counter → VALID"的用例。

测试可执行性：`run-tests.ps1` 存在；本任务未执行，`UNKNOWN`（不排除环境依赖，如 Rust 可执行、时间/网络）。

---

## 10. Security Gap Analysis

| 缺口 | 安全后果 | 证据 |
|---|---|---|
| 无 WITNESS_ACK 解码器 | 第 7–9 步的 mirror 绑定完全缺失；无法阻止外层字段与 Receipt 不一致的伪造帧 | 全仓零命中 |
| 单域 `IAM2-PAYLOAD-v1\0` | 无法实现 D2-AUTH-001；跨帧类型 payload 复用需依赖 Writer 重签（理论可行，但属实现前状态） | `iam_ccj.py:96` |
| 无 counter 状态 | 重放可被重复接受；无 REPLAY/CONFLICT 检测 | 无实现 |
| 无 duplicate index | EXACT_DUPLICATE 幂等性不存在 | 无实现 |
| IAM 管线未接线 | 现有系统**完全不校验** IAM 配置信任链；预算层与信任链层隔离 | `iam_pipeline` 仅测试导入 |
| pipeline 恒 BLOCKED | 不会误报 VALID（安全默认），但也无法提供任何真实保证 | `iam_pipeline.py:22-25` |
| anchor `SELECTED` 仅为候选 | 若被下游误当授权将产生越权 | `iam_pipeline.py` L45-47 |
| ZKP 未绑定 IAM | ZKP 目前不能证明任何 IAM 属性，存在"装饰性模块"风险 | §8 |

---

## 11. Implementation Dependency DAG

```
[G1 前置核对]  (D2 四项批准映射到接口；COMMIT v1 授权需求确认)
   │
   ├──────────────────────────────┬──────────────────────────────┐
   ▼                              ▼                              │
[G2 WITNESS_ACK decoder]     [G4-A persistence infra]            │
   │  依赖 G1 域分派决策          │  仅 schema / 事务接口 /        │
   │  (域查表 → envelope v1       │  持久化抽象 / 恢复需求 /       │
   │   → Receipt 提取 → 3 mirrors)│  并发测试设计                  │
   ▼                              │  不得接受 Receipt / 推进 counter│
[G3 stateless 九步]               │                              │
   │  依赖 G2 + 现有 Stage B–E    │                              │
   │  (第 6 步接线；第 7–9 步新增) │                              │
   │                              │                              │
   └──────────────┬───────────────┘                              │
                  ▼                                              │
        [G4-B counter/duplicate 状态集成]                         │
          ← 依赖 G3 稳定输出契约 + G4-A 基础设施交付               │
          ← 依赖已批准状态转换规则 / 原子事务 / 冲突与恢复语义      │
                  │                                              │
                  ▼                                              │
            [G5 E2E golden]  ← 依赖 G3 + G4-B
                  │
                  ▼
            [G6 Agent IAM 集成]  ← 依赖 G5 + 预算层（已有）
                  │
                  ▼
            [G7 ZKP 集成]  ← 依赖 G6 + ZKP 选型/公开输入定义
```

**依赖关系（与上图一致）：**

| 边 | 含义 |
|---|---|
| `G1 → G2` | G2 依赖 G1 的域分派决策 |
| `G1 → G4-A` | **G4-A 不依赖 G3 完成即可启动**，只需 G1 的接口边界 |
| `G2 → G3` | G3 依赖 decoder + 现有 Stage B–E |
| `G3 → G4-B` | G4-B 依赖 G3 的稳定 stateless 输出契约 |
| `G4-A → G4-B` | G4-B 依赖 G4-A 的 schema / 事务接口交付 |
| `G4-B → G5` | **G5 依赖 G3 + G4-B**（G4-A 单独不构成 G5 的充分前置） |
| `G5 → G6` | G6 依赖 G5 + 预算层（已有），不早于 G5 |
| `G6 → G7` | **G7 依赖 G6**；G7 不与 G6 并行，也不仅依赖 G5 |

**串行/并行判断：**

- **串行主链**：`G1 → G2 → G3 → G4-B → G5`。
- **并行分支**：G4-A 可在 **G1 之后**启动，与 G2 / G3 的准备工作并行；它不等 G3 完成。
- **汇合点**：G4-B 同时依赖 **G3 + G4-A**；**G4-B 不能仅因 G4-A 完成就启动**。
- **尾部串行**：`G5 → G6 → G7`；G7 **不得**与 G6 并行，也**不得**仅依赖 G5（G7 的既有前置"ZKP 选型 / 公开输入定义"继续保留）。
- G4-A 允许内容：SQLite schema 草案、事务接口、持久化抽象、崩溃恢复需求、并发测试设计、duplicate-index 存储结构草案。
- G4-A 禁止内容：Receipt 接受逻辑、counter 推进、写入 `ACCEPTED`、在协议语义未确定时自行决定状态转换。
- G4-A 只交付持久化基础设施准备，**不代表 counter / duplicate index 已实现**；对外状态接受能力仍取决于 G4-B 是否通过其前置条件。
- **G4-B 必须同时满足以下六项前置**（不得删减）：
  1. G3 stateless 验证的稳定输出接口；
  2. 完整验证成功状态；
  3. Receipt identity / duplicate 语义依据；
  4. **已批准**的 counter 状态转换规则；
  5. 原子事务边界；
  6. 冲突与恢复语义。
- 本文件不批准任何尚未批准的协议状态转换规则；第 4 项若缺失，G4-B 保持 `BLOCKED`。
- 必须等待额外协议授权：G1 中 COMMIT v1 映射仍 `PROPOSED`；G7 的 ZKP 生产授权决策未建立。
- 不可跳过的安全依赖：G3 不得绕过 G2；G4-B 不得在校验通过前写状态；G5 不得使用伪 golden。

---

## 12. Candidate Implementation Roadmap

> 路线图是**建议**，不是启动授权。任何阶段开始前需独立任务包 + 独立审查。

| 阶段 | 目标 | 前置 | 输出 | 测试 | 安全风险 | 验收 | 允许修改范围 | 禁止 | 审查点 |
|---|---|---|---|---|---|---|---|---|---|
| **G1** | 协议→接口映射核对 | 无（只读） | 映射表（4 项批准 → 代码常量/函数） | 文档核对 | 把 `APPROVED` 误当 `IMPLEMENTED` | 每项有落点或明确"未实现" | 仅新文档 | 改源码 | 完成后暂停 |
| **G2** | WITNESS_ACK v1 decoder | G1；D2-AUTH-001 | `decode_witness_ack_v1()` + 域查表 + fail-closed | 正例/负例/未知版本/未知 tag | 域选错 → 摘要验证失效 | 长度按 §12.1 公式逐字段校验（不得以固定总长作验收） | `iam_ccj.py`、新 `iam_witness_ack*.py` | 改 Receipt v2 | 版本/域表审查 |
| **G3** | 九步 stateless 接线 | G2；Stage B–E | 第 6 步接线 + 第 7–9 步比较 | 每步正负例；mirror 篡改 | 跳过第 5 步 | 9 步全绿 + 负例 | `iam_pipeline.py`、新模块 | 改九步顺序 | 逐步审查 |
| **G4-A** | 持久化基础设施准备 | **G1 之后即可启动**；可与 G2/G3 准备工作并行，不等 G3 | SQLite schema 草案、事务接口、持久化抽象、恢复需求、并发测试设计、duplicate-index 存储结构草案 | schema 单测、事务接口契约 | 误把基础设施当作已可接受 Receipt | 不含 Receipt 接受逻辑、无 counter 推进、无 `ACCEPTED` 写入 | 新持久化模块（仅骨架） | 接受 Receipt / 推进 counter / 写 ACCEPTED | 边界审查 |
| **G4-B** | counter + duplicate 状态集成 | **G3 稳定输出契约 + G4-A 基础设施交付**；并满足六项：完整验证成功状态、Receipt identity / duplicate 语义依据、**已批准** counter 状态转换规则、原子事务边界、冲突与恢复语义 | 状态机落地 + 原子事务 + 恢复 | 并发/崩溃/未知提交 | 并发重复 ADVANCE；G4-A 完成即误认为可接受 | Case A/B/C 全通过；六项前置逐项留证 | 新持久化模块 | 改协议语义 / 未获批准即实现状态转换 | 事务审查 |
| **G5** | E2E golden | **G3 + G4-B**（G4-A 单独不构成充分前置） | 真实 CCJ 流正负例 | 全链路 | 伪 golden | 可复现、可独立重算 | `tests/`、fixtures | 用 mock 替代真实签名 | 独立重算 |
| **G6** | Agent IAM 集成 | G5 + 预算层 | 一次真实请求走完 IAM | 集成 | 绕过 IAM | 每次决策有可验证记录 | coordinator/web/agent | 改协议 | 链路审查 |
| **G7** | ZKP 集成 | G6 + ZKP 选型/公开输入定义 + ZKP 生产授权 | public inputs 绑定 + verifier | circuit + 集成 | 装饰性 ZKP | 证明覆盖声明的 IAM 属性 | Rust + Python 适配 | 无授权上生产 | 证明系统评审 |

**必须等待额外协议授权的阶段**：G7（ZKP 生产授权决策未建立）；G1 内 COMMIT v1 映射使用需先取得独立决议。

### 12.1 Envelope v1 长度口径（校正原"56B / 275B / 277B"表述）

原报告把 `28B`、`56B`、`275/277B` 并列为"实测一致"的验收值，口径混淆。正确区分如下（唯一依据：`docs/research/I1.0-WITNESS-ACK-PROTOCOL-CLOSURE.md`，未修改）：

| 类别 | 对象 | 值 | 性质 |
|---|---|---|---|
| 固定长度 | `DOMAIN_PAYLOAD_WITNESS_ACK_V1` | **28 字节**（27B ASCII + 1B NUL） | **域常量**长度，与 envelope 长度无关；不随 payload 变化 |
| 固定长度 | `envelope_version` | 2 字节 | 协议固定 |
| 固定长度 | `receipt_v2_length` | 4 字节 | 协议固定 |
| 可变长度 | `receipt_v2` | `receipt_v2_length` 字节 | 由 Receipt v2 编码长度决定（最小 213B，取决于四个字符串长度） |
| 可变长度 | `external_witness_id`（tag20） | `5 + L` 字节，`L` = value 长度（1..128） | TLV：tag 1B + len 4B + value |
| 固定长度 | `witness_counter`（tag21） | 13 字节 | TLV：tag 1B + len 4B + value 8B |
| 固定长度 | `confirmed_record_digest`（tag22） | 37 字节 | TLV：tag 1B + len 4B + value 32B |

**通用公式**：

```text
Envelope length = 2 + 4 + receipt_v2_length
                + (5 + external_witness_id_length)
                + 13 + 37
              = 61 + receipt_v2_length + external_witness_id_length
```

**特定示例（不是协议固定长度）**：

- `275B` = 最小值示例：`receipt_v2_length = 213`（四个字符串各 1B）+ `external_witness_id_length = 1` → `61 + 213 + 1 = 275`。
- `277B` = G-1 示例：`receipt_v2_length = 215`（`activation_id = "ACT"` 3B）+ `external_witness_id_length = 1` → `61 + 215 + 1 = 277`。
- `56B` 仅在 `external_witness_id_length = 1` 时成立：`(5+1) + 13 + 37 = 56`；`L > 1` 时 TLV 总长与 envelope 总长同步增长。

**因此**：G2 的验收不得使用"固定 56B / 275B / 277B"，必须按逐字段长度校验，并由 parser 依协议约束验证 `receipt_v2_length`、`external_witness_id` 合法性。Receipt v2 的**协议上限**未在本审计中确定（`UNKNOWN`，需从 Receipt v2 schema 推导），本报告不假设上限、不引入新长度限制。

---

## 13. Minimum Viable Agent IAM + ZKP System

### 13.1 第一版必须实现

| 项 | 最小内容 |
|---|---|
| 模块 | `iam_witness_ack`（decoder）、`iam_pipeline` 接线、counter store（SQLite + `BEGIN IMMEDIATE`，可参考 `execution_store.py`） |
| API | 1 个验证入口：`POST /v1/iam/verify-ack`（body: 完整 CCJ 流） |
| 数据结构 | WITNESS_ACK v1 envelope；counter state `(witness_id, max_counter)`；duplicate index `(witness_id, receipt_bytes_digest, receipt_bytes)` |
| Agent identity / delegation | **当前为 `NOT IMPLEMENTED`**（见 §8.5）：已有 `subject_id`（签名保护、跨 grant 校验）+ executor 级授权原语，但无 Agent principal、注册/生命周期、delegation。第一版仍须**设计并实现** Agent identity 与 delegation 数据模型；IAM 授权决策必须同时检查 Agent identity、delegation、permission scope 与 budget |
| IAM 检查 | 九步 stateless + counter 裁决，并校验 delegation 链与权限范围（当前无实现） |
| Receipt / Journal | 每次决策写一条 journal 记录，含 ACK digest 与 counter 结果 |
| ZKP circuits | **第一版可暂缓**（见 13.2） |
| E2E tests | 正例 1、mirror 篡改 3、重放 1、并发同 counter 1 |

### 13.2 第一版可以暂缓

- SERVING_ADMITTED（`BLOCKED`）；ACTIVATION_REVOCATION（`OUT_OF_SCOPE`）。
- 跨 activation 索引生命周期（`DEPLOY-UNKNOWN`）。
- 多 Agent 组合场景。

### 13.3 未来扩展

- Envelope v2（**未授权**）；COMMIT v1 映射正式化；ZKP 规模化性能。

### 13.4 ZKP 必须说明的语义（否则就是装饰）

当前实现**无法**回答"ZKP 证明什么"，因为它没有绑定 IAM 状态。若要保留 ZKP，第一版必须先定义：

- **证明**：给定公开的 (witness_id, counter, commit_digest, 策略参数)，存在一份满足九步约束的 WITNESS_ACK 与 Receipt；
- **公开**：策略相关的最小字段（如 counter、commit_digest、决策结果）；
- **隐藏**：Receipt 明细、密钥标识；
- **依赖状态**：counter state 与 trust root snapshot；
- **进入决策链**：verifier 结果作为 `iam_pipeline` 的一个 stage，而不是旁路展示。

在上述定义落地前，ZKP 不应进入第一版。

---

## 14. Authorization Boundaries

| 对象 | 状态（本审计不改变） |
|---|---|
| WITNESS_ACK 独立域常量 28B | `APPROVED`（D2-AUTH-001） |
| `(0x0002,2)` → 该域 | `APPROVED` |
| Envelope v1 / 版本集合 `{1}` | `APPROVED` |
| COMMIT v1 mapping | `PROPOSED` |
| SERVING_ADMITTED | `BLOCKED` |
| ACTIVATION_REVOCATION | `OUT_OF_SCOPE` |
| WITNESS_ACK decoder / domain dispatch 实现 | `NOT IMPLEMENTED` |
| Counter 持久化 / 恢复 | `NOT IMPLEMENTED` / `DEPLOY-UNKNOWN` |
| E2E golden | `NOT IMPLEMENTED` |
| Pipeline 最终 VALID | `NOT ESTABLISHED` |
| 生产集成（Web/Backend/Agent/IAM/ZKP） | `NOT INTEGRATED` |

**本审计不产生任何新授权，也不构成 I1.1 启动授权。**

---

## 15. Risks & Open Questions

1. **COMMIT v1 映射仍 `PROPOSED`**：G3 第 6 步在真实环境中使用 COMMIT anchor 前，是否需要独立决议？——需协议决策者裁定（`BLOCKED`）。
2. **域分派落点**：D2-AUTH-001 批准的独立性要求 `iam_ccj.py` 从单常量改为查表；这会改变现有 COMMIT 摘要计算路径吗？——审计结论：不需要改变 COMMIT v1 的域值，但需要在同一处引入查表（实现风险 `IMPLEMENTATION_DEPENDENT`）。
3. **`iam_pipeline` 接线目标**：接到 coordinator 还是新建验证服务？——未决（架构选择）。
4. **counter 与 journal 的关系**：是否复用 journal 存储，还是独立 DB？——`IMPLEMENTATION_DEPENDENT`。
5. **ZKP 定位**：现有 Rust 实验（158 个 `.rs`）与 IAM 无绑定，是否作为 G7 基础仍需评估。
6. **测试执行环境**：`run-tests.ps1` 的可复现性未验证（`UNKNOWN`）。
7. **发现但未修复的缺陷**：本轮未发现明确的实现 bug；仅发现结构性缺口（不做修复，符合任务约束）。

---

## 16. Final Readiness Assessment

```text
IMPLEMENTATION_READINESS      = NOT_READY
WITNESS_ACK_DECODER           = NOT_IMPLEMENTED
STATEFUL_COUNTER              = NOT_IMPLEMENTED
E2E_VALIDATION                = NOT_IMPLEMENTED
AGENT_IAM_INTEGRATION         = NOT_INTEGRATED
ZKP_INTEGRATION               = NOT_INTEGRATED
NEXT_RECOMMENDED_TASK         = I1.1-WITNESS-ACK-DECODER-IMPLEMENTATION (需先完成 G1)
PROTOCOL_AUTHORIZATION        = UNCHANGED
PRODUCTION_IMPLEMENTATION     = NOT_STARTED_BY_THIS_TASK
```

**判断依据摘要：**

- 有真实实现的：CCJ 解析、Writer 验签、Receipt v2 编解码/验签/语义、Trust Root、key resolution、COMMIT payload 解码、Stage B–E、JointDecision 双签验证。
- 完全缺失的：WITNESS_ACK 解码、outer mirror、counter/duplicate index 持久化、E2E。
- 未接线的：整个 IAM 验证管线。
- 因此 **不能** 把该仓库描述为"已具备 Agent IAM 验证能力"；它目前是一个**分层完备、但顶层缺失且未接线**的验证原语集合。
