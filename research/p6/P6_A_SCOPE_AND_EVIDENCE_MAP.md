# P6-A — 论文主线对齐与主张—证据矩阵

```text
阶段：P6-A — Paper Scope Alignment & Claim–Evidence Matrix
Repo：kaikai-cao/online-agent-budget-lab（kaikai-cao/online-agent-budget-lab）
Parent SHA：28ce980597f172fe488ce87a967f6ce278af4f0e
Branch：research/p6-a-paper-scope-evidence-map
Worktree：D:\Research\worktrees\p6-a-paper-scope-evidence-map
类型：DOCS ONLY · 不新增实验 · 不改生产代码 · 不改既有论文/大纲/冻结证据映射
目标状态：READY_FOR_INDEPENDENT_REVIEW
唯一新增文件：本文件（research/p6/P6_A_SCOPE_AND_EVIDENCE_MAP.md）
```

> 本阶段只做证据盘点与论文定位。所有结论均交叉核对设计文档、实现源码、测试、原始/聚合数据与报告；不凭旧报告中的总结性措辞判定"已验证"。状态标签见 §B。本文不新增任何安全结论，不重开 E1–E6，不启动 P6-B/P6-C。

### P6-A-R1 澄清（相对独立审查的两处口径修订）

本文件在 `research/p6-a-r1-evidence-clarification` worktree 做**窄修订**，Parent 为 P6-A 提交 `ac63f2373b75a19dd07dbc5081888700f87d8cb0`。只修订两类口径，不改研究路线判断、不改状态标签定义、不改任何历史实验或生产代码：

1. **Runtime 集成 VERIFIED 口径拆分**：把"Runtime 主路径有完整测试"与"P2.5.1 Multi-Agent 三证明已接入该路径"分开核定（见 §B 表 Runtime 行、新增 §B.2）。
2. **完整 R_auth 状态按后续阶段重新核定**：把"电路关系层已实现的约束"与"协议/系统层已闭合的信任链"分开，不再只引用 B_3_3_1 的早期状态判断后续全部工作（见 §A.3、§B 表相关行、新增 §B.3）。

证据核查仅读取源码/测试/报告，未重跑任何实验，未改 `src/`、`web/`、电路、Schema 或既有报告。

### P6-A-R2 澄清（Runtime 集成与 Verifier 证据边界修正）

本文件在 `research/p6-a-r2-runtime-evidence-clarification` worktree 做**第二轮窄修订**，Parent 为 P6-A-R1 提交 `e6f6710ec217beab085e6e4436451bd318b54f23`。R1 独立审查指出两处仍需收紧：把"接口存在"误读为"生产集成完成"，以及把三证明验证逻辑笼统归入 R1CS 电路实现。R2 只改本文件的 §B 标签定义、§B 表 Runtime 行、§B.2、§B.3、§E 与修订记录，不改研究路线、不改 A–F 章节骨架、不改任何历史实验或生产代码：

1. **五层证据拆分**：把"三证明 verifier / Web adapter 实现"、"RuntimeProofGate / RuntimeExecutionService 接口与装配"、"WebGateway 配置装配"与"端到端 Runtime 执行证据"分开核定，逐层给出证据标签（见 §B.2）。
2. **修正 R1 一处事实表述**：R1 写"`src/`/`web/` 无 `TripleProof`/`B318` 引用"；本轮核查确认 `web/proof_service.py:56,89-95` 确有 `b318_proof`、`_B318_FIELDS` 等字段校验，准确说法见 §B.2。
3. **Verifier 分类**：把电路关系层（真实 Arkworks R1CS/Groth16）与跨证明验证层（三份独立 proof + 公共输入相等检查，非聚合/非递归）分列（见 §B.3）。

本轮仅只读核查源码、测试与历史报告，未重跑任何实验，未改 `src/`、`web/`、`experiments/` 或任何历史报告。

---

## A. 研究路线关系

仓库里存在四条材料线。它们不是同一篇论文，也不能直接混成一个故事。下表先给出定位，再逐条说明继承、重叠与差异。

| 材料线 | 研究对象 | 核心问题 | 状态 |
| --- | --- | --- | --- |
| PC-1A（`research/paper_pc1a/`） | 单跳 Parent→Child 委托 + 不变 ZK 关系 | Runtime 如何在不改电路的前提下强制委托真实性、显式信任边界与 at-most-once 失败语义 | 大纲/证据映射/正文 V0 已冻结；证据分级为"empirical systems security evaluation" |
| P2.5（`research/p2_5_multi_agent_authorization/`） | 多 Agent 授权模型 | 委托权限非扩张、协作、预算层级、最小化披露 | 只定义语义与可验证判据，明确"不实现协议/电路/业务代码" |
| P2.5.1（`research/p2_5_1_multi_agent_minimal_relation/`、`experiments/p2_5_1_*`、`experiments/p2_5_2_*`） | 多 Agent 最小关系、电路与系统集成 | 把 P2.5 目标落到 R1CS/Groth16 子集与 Proof→Runtime 接口 | 若干部件为真实 Groth16 实现；完整关系、信任链与生产装配仍有明确缺口 |
| P5（`reports/P5_A_PERFORMANCE_PROTOCOL.md`、`P5_B_E1..E6_REPORT.md`） | Agent Runtime 性能与持久化 | 密码学成本、单次/重复调用、并发、存储增量、瓶颈分解 | 冻结协议下的只读/测量实验；限定测试 Setup、单机、单库 |

### A.1 PC-1A：单跳委托的 Runtime 论文

- 冻结定位见 `research/paper_pc1a/CONTRIBUTION_POSITIONING_V1.md:9-35,157-182` 与 `PAPER_OUTLINE_V1.md:10-31`：研究问题是"围绕一个**不变**的 ZK 授权关系，Runtime 如何强制一条真实、当前有效的 Parent→Child 委托"，并把信任边界显式化、在预算/派发部分失败时保持可审计的 at-most-once 语义。
- 三项贡献分别是：Runtime 委托层（`parent_delegation.py` / `parent_registry.py` / `parent_delegation_runtime.py` / `agent_runtime.py`）、at-most-once 授权与派发 + effect evidence（`web/store.py` / `web/server.py`）、分级证据包（`experiments/s1_4_runtime_benchmark/`、`experiments/s1_5_pc1a_*`）。见 `CONTRIBUTION_EVIDENCE_MAP_V1.md:19-60`。
- 明示的 open boundary：v1 只允许 `path_depth=1`，不声称多跳；PI1 未接入 Runtime Gate；P-1（PI2 opening vs envelope scope）、P-2B（首个 Anchor 部署仪式）、P-3（scope-label 映射）均阻塞；无 sink oracle，故只称 at-most-once，不称 exactly-once。见 `CONTRIBUTION_POSITIONING_V1.md:121-155`、`PAPER_OUTLINE_V1.md:283-296`。
- 结论：PC-1A 是**一条已完成冻结初稿、已明确边界的单跳委托论文线**，不是多 Agent 论文，也没有覆盖 P2.5 的多主体目标。

### A.2 P2.5：多 Agent 授权模型（目标，不是实现）

- `research/p2_5_multi_agent_authorization/MULTI_AGENT_AUTHORIZATION_MODEL.md:3-9` 定义核心问题：多 Agent 通过委托、协作、并发完成 tasks 时，如何保证权限合法、不在委托链中扩张、授权与执行可独立验证，并尽量减少身份/协作关系泄露；文件中明确"本文件只定义语义与可验证判据，不实现协议、电路或业务代码"。
- §7 判据总表（`:337-353`）逐项标注当前 O2 是否覆盖：Scope 不扩张、委托深度、预算分配、委托凭据真实性、权限交集、子任务分解、撤销传播均为"否"；Replay 与并发一致性为"部分/弱"，Privacy/Auditability 为"部分"。
- `THREAT_MODEL_AND_SECURITY_GOALS.md:3-6` 明确所有目标为"待验证的研究目标，不是已证安全性质"；`:148-154` 结论：多 Agent 版 Delegation Non-Amplification、Scope Confinement、并发一致性"尚无直接证据"，Privacy/Auditability 只能表述为可测泄露面与最小化证据集目标。
- 允许 Agent 之间任意串通，但信任根（Anchor Issuer / attestation 签发方 / VK / 时钟 / 状态服务 / Journal）不在串通范围内（`:30-36`）。
- 结论：P2.5 是**上位目标与设计语义层**，为 P2.5.1 提供问题定义，本身不提供实现或实验证据。

### A.3 P2.5.1：最小关系、电路与集成

- 设计文档层仍是设计：`MINIMAL_AUTHORIZATION_RELATION.md:5-10`、`PROOF_RELATION_AND_SYSTEM_INTEGRATION.md:3-10` 均标"研究设计，未实现电路/协议/业务代码"，关系标签 `P2_5_1_MINIMAL_MULTI_AGENT_V0` 为"设计标签，尚未冻结、尚未实现"。四层分离（身份认证 / 委托授权 / 持有者证明 / 实际执行授权）见 `MINIMAL_AUTHORIZATION_RELATION.md:14-23`。
- 实现层在 B 阶段逐步落地，且**明确是子集**：
  - `B_3_1_1_GROTH16_FEASIBILITY_SPIKE.md:15-23`：Arkworks 0.5 可行性 spike，不含完整 255 层 SMT 电路、批量更新、Groth16 setup/prove/verify 实测或生产替换。
  - `B_3_2_END_TO_END_PROOF_COMPOSITION.md:26-43`：真实 O2 Groth16 proof + B.3.1.8 Groth16 proof + DualProofVerifier 跨证明 request_commit 绑定，含 request 替换导致 `RequestCommitMismatch` 的负例。
  - `B_3_3_1_RAUTH_CORE_IMPLEMENTATION.md:9-49`：`R_auth_core_v1` 是**真实 Arkworks R1CS 电路**，84,445 约束、30 tests（25 个 R1CS 负例）、一次真实 Groth16 setup/prove/verify 成功且公开输入篡改后 verify 失败；但明确"完整 R_auth：NOT_IMPLEMENTED / NOT_CLAIMED"、"生产使用：NOT_APPROVED"、"soundness/ZK/匿名性/性能优势：NOT_CLAIMED"，且 Task/Assignment、O2 Request Body、ResourceEdgeMap、PoP/Receipt 未实现。**注意**：这是 B_3_3_1 当时（电路子集刚落地时）的状态；"完整 R_auth NOT_IMPLEMENTED" 指协议/系统层未闭合，不能据此否定 B_3_3_2 之后的电路约束进展，详见 §B.3 的分层核定。
  - `B_3_3_2` / `B_3_3_3` / `B_3_3_4`（62/93/104 tests）、`B_3_3_5_1`（128 tests）、`B_3_3_5_3` 三证明 verifier（21 tests）后续补上 Task Assignment Binding、O2 Request Task Binding、O2 Edge Allocation Binding、ResourceEdgeMap R1CS 与三证明验证。
  - `experiments/p2_5_2_private_invocation_proof/`（PI1）是独立真实 Groth16 crate：R1 单跳委托授权 + R2 私有属性凭据/调用合规，`groth16_integration.rs` 完成 setup/prove/verify 与公开输入篡改拒绝；冻结边界明确 R3 runtime binding **未实现**、无递归委托、无全局 nullifier/跨执行器防重放、无预算状态证明、无外部 exactly-once。
- `C_0_END_TO_END_RELATION_CLOSURE.md:108-114` 在源码核对基础上列出仍"明确未实现"：ResourceEdgeRootRecord / Publisher 签名 / Registry 真伪 / map_epoch 新鲜度 / ledger_state_version CAS / 回滚保护；层级 Allocation Ledger 的 reservation/commit/release；O2 电路内 SHA256/canonical JSON 原像证明；Executor/Journal 与三证明验证器的密码学锚点连接；全部 Web API / 数据服务 / Dashboard。B_3_3_0 性质矩阵（`:463-482`）在 R_auth 实现前判定 Scope 非扩张/DelegationState/凭据一致性/Task 覆盖为缺口；后续 B_3_3_1+ 已在**子集层面**补上，但信任链与生产装配仍未闭合。
- 结论：P2.5.1 提供**真实但分层的电路证据**（R_auth_core 子集、R1/R2 单跳、若干组合电路），证明"这些字段在电路中确实被约束"，但**不等于完整多 Agent 授权协议已实现或已证安全**；链下 Registry/Issuer 验签、PoP、可信时钟/epoch、Allocation Ledger CAS、撤销发布、Journal 连续性均由系统承担，proof 不替代。

### A.4 P5：Runtime 性能与持久化（性能证据，不是安全证据）

- 冻结协议 `P5_A_PERFORMANCE_PROTOCOL.md` 定义 Q1–Q6 与指标口径（§3.1–3.4）、inclusive/exclusive 计时（§3.3）、吞吐/并发（§3.4）、E6 模式 A/B 互斥规则（§7.3）、有效性威胁（§9），并规定历史基线永不与新数据同表求均值（§8）。
- E1/E2/E3/E4/E5/E5-R1/E6 均为 READY_FOR_INDEPENDENT_REVIEW 的独立报告；E6 以只读汇总方式把 E1/E2/E4 组织为证据链，不新增测量。
- 结论：P5 提供**性能与瓶颈证据**，限定测试 Setup/测试 VK、单机、单库；它不是多 Agent 安全实验，不能独立证明多 Agent 授权安全性。

### A.5 四线关系小结

- **继承**：P2.5 继承并推广 PC-1A 的单跳委托思想为多主体模型；P2.5.1 把 P2.5 目标落到最小关系与电路子集；PC-1A 的实现（不变 ZK 关系 + Runtime 委托层 + effect evidence）是 P2.5.1 Runtime 集成的经验基础。
- **重叠**：四线都共享底层 O2/R_auth Groth16 关系与 Ed25519/Receipt/Journal 基础设施；PC-1A 与 P2.5.1 都涉及"委托、scope、预算、绑定"。
- **差异**：PC-1A 聚焦单跳、Runtime 边界与失败语义（已完成论文）；P2.5/P2.5.1 聚焦多主体、权限非扩张与组合电路（部分实现）；P5 聚焦性能与瓶颈（实验证据）。不能因为仓库已有 PC-1A 正文就默认多 Agent 目标已被覆盖，也不能因为 P2.5 目标更广就否定 PC-1A 已有工作。

---

## B. 贡献—证据映射

状态标签（统一口径）：

- `VERIFIED`：源码、测试或可复现执行证据直接支持。
- `REPORTED`：历史报告有记录，但本轮未独立复现。
- `DESIGNED`：仅有设计、接口或预留结构，不能证明完整实现或生产装配。
- `MISSING`：经核查确认缺少对应实现或证据。
- `NOT_VERIFIED`：本轮无法确认；不擅自升级为 `VERIFIED` 或 `MISSING`。
- `NOT_CLAIMED`：论文明确不作该项安全或系统性质声明。

> 说明：本表状态是**P6-A 盘点时的证据状态**，沿用"多 Agent 安全实验是否存在"的严格判据。电路子集的 R1CS/Groth16 可执行性记为 VERIFIED，但"完整多 Agent 授权安全性"因缺少端到端安全实验与生产信任链，记为 DESIGNED / MISSING。

| 研究主张 | 实现证据 | 测试证据 | 实验数据 | 状态 |
| --- | --- | --- | --- | --- |
| 多 Agent 权限约束（委托链上 scope 子集） | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs`（R_auth_core_v1：Root Anchor + Credential Chain + 四维 Scope 非扩张 + DelegationState 转换，`P2_5_1_B_3_3_1_RAUTH_CORE_IMPLEMENTATION.md:9-49`）；后续 `b3_3_2/3/4` task/O2/edge allocation binding | auth_scope_chain `tests/auth_scope_chain.rs`（2032 行）、`tests/root_authorization_anchor_binding.rs`、`tests/runtime_commitment_vectors.rs`；B_3_3_1 30 tests（25 R1CS 负例）+ B_3_3_2/3/4 62/93/104 tests | 无独立"多 Agent 协作越权被阻止"的端到端安全实验；仅 R_auth_core 子集 R1CS/Groth16 可执行证据 | **VERIFIED**（子集电路约束）；**MISSING**（完整多 Agent 安全实验） |
| 委托权限非扩张 | `MINIMAL_AUTHORIZATION_RELATION.md:173-208` 定义 Scope 四维子集 + DelegationState 转换；`b3_3_1` 电路约束四维子集与 depth/remaining/expiry/policy/cost cap | R_auth_core 25 个 R1CS 负例（含 scope 扩张、depth 重置、remaining 增大、expiry 延长，`P2_5_1_B_3_3_1_RAUTH_CORE_IMPLEMENTATION.md`）；PI1 `tests/adversarial_cases.rs` | 正负例为电路级 `is_satisfied()` 结果，非真实多主体协作攻击样本 | **VERIFIED**（电路子集）；**DESIGNED**（模型层的撤销/串通/协作场景） |
| 预算层级与约束 | `MINIMAL_AUTHORIZATION_RELATION.md:73-100,189-208` DelegationState 与 allocation 承诺；`BUDGET_ALLOCATION_AND_CONCURRENCY.md`（分配树 `sum(child_allocations) <= F_parent`）；D11.3 StateStore CAS 作为参照 | 预算守恒设计级状态机脚本 `ALL_EIGHT_SCENARIOS_PASS` 等（`P2_5_1_A_1_1_*/`、`P2_5_1_A_1_1_*.md`）；B_3_1_5/6 allocation state+membership 电路 75/91 tests | E4 并发预算扣减一致（单机单库 c≤8，900 次全成功）；E5 ExecutionStore 持久化增量；**层级 Allocation Ledger 的 reservation/commit/release 仍 not implemented（C.0:111）** | **DESIGNED**（层级预算电路/ledger）；**VERIFIED**（单库预算扣减观测，E4）；**MISSING**（多 Agent 全局预算守恒实验） |
| ZKP 授权与隐私边界 | PI1 `src/public_inputs.rs`（冻结 9 公开输入）、`src/relation.rs`、`src/witness.rs`；`B_3_0_PRIVACY_VIEW_PROOF_INTERFACE.md`；`TRUST_BOUNDARY_AND_HOLDER_BINDING.md` | `tests/commitment_vectors.rs`、`tests/native_relation.rs`、`tests/groth16_integration.rs`（setup/prove/verify + 公开输入篡改拒绝）；PI1 `README.md` 冻结边界 | 无 verifier-view 泄露面实验；明文身份/委托路径/协作关系最小化仍为设计目标 | **VERIFIED**（R1/R2 relation 与 Groth16 可执行）；**DESIGNED/REPORTED**（隐私泄露面）；**NOT_CLAIMED**（形式化 ZK/匿名性/不可关联性） |
| Runtime 集成（Admission、Reserve、Complete）—— PC-1A 单跳主路径 | `web/runtime_execution.py`、`src/online_budget/agent_runtime.py` RuntimeProofGate；`web/store.py` 状态机/CAS；PC-1A `CONTRIBUTION_EVIDENCE_MAP_V1.md:26,34-39` | `tests/test_web_runtime_http_e2e.py`、`tests/test_web_authorization_state_machine.py`；真实 HTTP E2E | E2 单次调用分解（n=100）、E3 连续调用（k=1/10/50）、E6 Mode A 分解 | **VERIFIED**（PC-1A 单跳委托 Runtime 主路径，本阶段未重开） |
| Runtime 集成 —— P2.5.1 三证明接入该 Runtime 主路径 | 分五层核定，见 §B.2：verifier 在 `experiments/p2_5_1_b3_cross_proof_verifier/`，adapter 在 `experiments/p2_5_1_web_proof_adapter/`，经 `web/proof_cli.ProofCliRunner` 以 CLI 子进程暴露；`web/proof_service.py:56,89-95` 有 `b318_proof`/`_B318_FIELDS` 请求字段校验；生产入口 `run_web.py:40,75-87` 把同一 `proof_runner` 同时注入 `GatewayConfig(proof_runner=)` 与 `RuntimeExecutionService(verifier=)`，后者在 `runtime_execution.py:547-554` 构造 `RuntimeProofGate`，Gate 在 `agent_runtime.py:280,440-445` 调用注入的 `verifier.verify` 并把 `proof_bundle` 贯穿主路径。`/proofs/verify`（`server.py:828-834`）是**另一条**独立 HTTP 链 | adapter `tests/cli_protocol.rs`（`CARGO_BIN_EXE_p2-5-1-proof-verify-cli` 真实子进程）、`root_projection_e2e.rs`（真实 TrustAdapter）；三证明 verifier `tests/r_auth_b318_dual_proof.rs`（真实 Groth16 setup/prove/verify + 篡改负例）；opt-in `tests/test_web_runtime_http_e2e.py` 经真实 CLI 贯穿 HTTP→Runtime→Gate→CLI→Coordinator→Executor→Audit | M1.2-B 报告记录 `Ran 3 tests in 84.464s … OK`（真实三路径，本轮未重跑）；M1.2-REAL-PROOF-CLI 报告 `E2E_RESULT: PASS`、F1 报告 `CLI_OUTCOME: VALID`（本轮未复现）；C.2 B2.2 报告本身用 fake runner、未跑真实二进制/生产配置 | **分层**：实现与装配代码路径 `VERIFIED`；历史 opt-in 真实 E2E 运行结果 `REPORTED`（本轮未复现、独立审查仍 `NOT_VERIFIED`）；生产 Rust 二进制/真实生产配置部署 `NOT_VERIFIED`；"Multi-Agent 协作安全" `NOT_CLAIMED`。三证明集成到单 Agent Runtime 主路径 ≠ 多 Agent 协作授权贯通 |
| 并发扩展性 | `web/store.py` ExecutionStore、`BEGIN IMMEDIATE` 写事务、operation_id/Nullifier 防重放；E4 harness（`experiments/p5_benchmark/harness/e4_*`） | E4 一致性：900 次全成功、预算/防重放精确一致（REPORTED，本阶段不重跑） | E4 单机单库 c=1/2/4/8 吞吐 18.94→70.02 ops/s、p95 1.8×→3.0×；E5 A2−A0 配对 mean 50,304.439 µs（n=300）；E6 瓶颈定位 | **REPORTED**（并发一致性与存储数据）；**NOT_CLAIMED**（多机/分布式/全局一致性） |
| PC-1A 单跳委托 + 不变 ZK 关系 + at-most-once effect | `parent_delegation.py`、`parent_registry.py`、`agent_runtime.py`、`web/store.py`、`executor.py`（DispatchAdmissionDenied） | `test_parent_delegation.py`（59）、`test_runtime_parent_delegation_gate.py`（58）、`test_parent_registry.py`（93）、T4a/T4b 真 HTTP | 200 配对样本、42-case 混合证据矩阵、真实 HTTP 故障恢复 | **VERIFIED**（对应 `CONTRIBUTION_EVIDENCE_MAP_V1.md` 冻结状态；本阶段未重开） |

### B.1 状态分布要点

- 电路层（R_auth_core 子集及 B_3_3_2–B_3_3_5.3 的 binding / 三证明 verifier、PI1 R1/R2、组合 verifier）为 `VERIFIED`，但每一项的边界均为"电路内约束 / 独立 proof 验证"，不含链下信任链（详见 §B.3）。
- 模型层（P2.5 多主体语义、撤销、串通、全局预算）为 `DESIGNED`，缺少端到端安全实验。
- 性能层（E1–E6）为 `VERIFIED`/`REPORTED`，但范围限定测试 Setup、单机单库。
- 生产装配（PI1 R3、层级 Ledger、Web API/Dashboard、信任链 CAS）为 `MISSING`。
- 形式化安全、exactly-once、全局一致性等为 `NOT_CLAIMED`。

### B.2 澄清一：Runtime 集成的 VERIFIED 口径拆分（R2 五层细化）

独立审查指出：把"Runtime 主路径有完整测试""存在 verifier 接口""三证明已接入生产 Runtime"合成一句 VERIFIED 会误读。现按**五个不同层次**拆开，逐层单独给证据标签；"实现存在"不再替代"生产端到端集成"。

| 层次 | 核查到的代码/证据位置 | 状态 |
| --- | --- | --- |
| ① 三证明 verifier 实现（O2 / R_auth / B318） | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`：`O2RAuthB318ThreeProofVerifier::verify_three_proof` 用三把**独立** prepared VK 分别做 Groth16 verify，再做 6 项跨证明公共输入相等检查（O2.PI[1/2/3]↔R_auth.PI[7/8/9]，即 request_commit / policy_version / op_digest；R_auth.PI[10/7/11]↔B318.PI[0/1/2]，即 allocation_state_commit / request_commit / edge_binding_commit），另加 1 项 R_auth.PI[12]（resource_edge_root_commit）与受信任 ResourceEdgeRoot commitment 的比较——后者是证明公开输入对外部受信任锚点的核验，不是证明间绑定，不计入 6 项跨证明等式；`tests/r_auth_b318_dual_proof.rs`、`tests/dual_proof_verifier.rs` 以真实 setup/prove/verify + 篡改负例验证 | **VERIFIED**（源码与测试） |
| ② Web adapter 接口与实际调用 | `experiments/p2_5_1_web_proof_adapter/src/lib.rs:150-186` `TrustedRuntime::verify` 真实构造 `O2RAuthB318ThreeProofVerifier` 并经 `ThreeProofRootAdapter::verify_three_proof_with_root_id` 调用；`src/main.rs` 每请求一个 CLI 进程；Python 侧 `web/proof_cli.py:374-498` `ProofCliRunner.verify` 用白名单环境 spawn 子进程、校验 `protocol_version`/`request_id`/`outcome` | **VERIFIED**（接口与调用链代码）；真实二进制运行结果 **REPORTED**（M1.2-REAL-PROOF-CLI `E2E_RESULT: PASS`、F1 `CLI_OUTCOME: VALID`，本轮未复现） |
| ③ `RuntimeProofGate` / `RuntimeExecutionService` 接口与调用路径 | `src/online_budget/agent_runtime.py:148-291` Gate 从受信任上下文重算四项终端绑定、比对 R_auth 公共输入，再调用注入的 `verifier.verify(payload, request_id)`（`:280`）；`:440-445` 在预算与派发前 `enforce` proof_bundle。`web/runtime_execution.py:547-554` 构造 Gate 注入 `self.verifier`，`:595-599` 把 proof_bundle 传入 `run_tool_call` | **VERIFIED**（接口与代码路径；Gate 只依赖通用 `verify` 接口，本身不是三证明凭据） |
| ④ `WebGateway` 配置装配与 proof bundle 传递 | `run_web.py:40,75-87`：单一 `proof_runner = load_proof_runner_from_env(...)` 同时注入 `GatewayConfig(proof_runner=...)`（供 `/proofs/verify`）与 `RuntimeExecutionService(profiles=..., verifier=proof_runner, ...)`（供主路径）；`proof_bundle` 由 HTTP body（`:885-908`）进入状态机，经 `:1069,1193` 传入 `execute_prepared`。注：`web/proof_service.py:56,89-95` 确有 `b318_proof`/`_B318_FIELDS` 请求字段（据此修正 R1"web/ 无 B318 引用"表述） | **VERIFIED**（装配与传递代码路径）；生产 Rust 二进制与真实生产配置是否加载 **NOT_VERIFIED**（C.2 B2.2 报告明确用 fake runner、未跑真实二进制/生产配置） |
| ⑤ 端到端 Runtime 执行证据 | 测试代码：`tests/test_web_runtime_http_e2e.py`（真实 HTTP→Runtime→Gate→官方 CLI→Coordinator→Executor→Audit，含 `PROOF_INVALID` 拒绝与 Root mismatch 负路径）、`tests/test_web_real_proof_cli_e2e.py`、`tests/test_web_authorization_state_machine.py`。历史运行：M1.2-B 报告 `Ran 3 tests in 84.464s … OK`（真实三路径）、全套 `1634 … OK`（opt-in，需 `P2_5_1_RUNTIME_HTTP_E2E=1`） | 测试代码与装配路径 **VERIFIED**；opt-in 真实运行结果 **REPORTED**（本轮未重跑）；报告自身独立审查 **NOT_VERIFIED**；生产可用性 **NOT_CLAIMED** |

**判据（R2）**：
- ①②证明"三证明 verifier 与 adapter 真实存在且可真实验证"，这部分工作保留为 VERIFIED / REPORTED，不因 R2 降低。
- ③④证明"存在把该 verifier 装配进 Runtime 主路径的代码路径"，但这只是接口与装配，不等于生产部署；不能因 `RuntimeProofGate` 存在就说三证明已生产集成。
- ⑤中 `/proofs/verify`（`server.py:828-834`）是与主路径**并列**的独立 HTTP 端点，二者共享同一 `proof_runner` 但不是同一调用链；独立端点通过不等于主路径三证明贯穿的证据。
- 真实 E2E 结果目前来自历史报告（REPORTED），本轮不重跑，其独立审查状态为 `NOT_VERIFIED`。整体口径是"实现与代码路径 VERIFIED、历史运行结果 REPORTED、生产可用性 NOT_VERIFIED / NOT_CLAIMED"，而非笼统的 VERIFIED 或 MISSING。这一区分不改变 P6-A 的研究路线结论，只收紧状态口径。

### B.3 澄清二：电路关系层与跨证明验证层分类（完整 R_auth 状态重新核定）

独立审查指出两点：不能只引 B_3_3_1 的早期"完整 R_auth NOT_IMPLEMENTED"判断后续全部工作；也不能把 B_3_3_5_2 / 5_3 的工作全部描述成"R1CS 电路实现"。现按三个层次分类——**电路关系层**、**跨证明验证层**、**协议与系统层缺口**——三者不可互相替代。

#### B.3.1 电路关系层（真实 Arkworks R1CS / Groth16 关系与 binding 子集）

以下为真实约束系统与 Groth16 证明关系，**VERIFIED**，有源码、测试与可复算结果：

| 阶段 | 新增约束 | 测试 |
| --- | --- | --- |
| B_3_3_1（`:9-49`） | `R_auth_core_v1`：Root Anchor + Credential Chain + 四维 Scope 非扩张 + DelegationState；84,445 约束 | 30 tests（25 R1CS 负例），一次真实 Groth16 setup/prove/verify + 公开输入篡改拒绝 |
| B_3_3_2（`:14`） | Root Task → Subtask → Assignment → Task，绑定 terminal Credential / exec Agent / 直接 parent / terminal Scope / 单次成本上限 | 62 tests |
| B_3_3_3（`:14`） | O2 Request Body opening，R1CS 内部重算 `request_ref`/`request_commit`/`op_digest`，字段替换即约束失败 | 93 tests |
| B_3_3_4 | O2 Edge Allocation Binding | 104 tests |
| B_3_3_5_1 | ResourceEdgeMap R1CS | 128 tests |

#### B.3.2 跨证明验证层（verifier、公共输入一致性、接口与 adapter）

这一层**不是新的 R1CS 电路**，而是对 B.3.1 各电路已生成 proof 的独立验证与跨证明一致性检查，**VERIFIED**（代码与测试）：

- `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`：`O2RAuthB318ThreeProofVerifier` 以三把独立 prepared VK 分别 `Groth16::verify`，再按冻结顺序做 6 项跨证明公共输入相等检查（O2↔R_auth 三项、R_auth↔B318 三项），另加 1 项 R_auth 的 `resource_edge_root_commit` 与受信任 ResourceEdgeRoot commitment 的比较——后者是证明对外部受信任锚点的核验，不属于证明间相等检查（见 §B.2 层次①）；另含 `DualProofVerifier`（O2+B318，request_commit 链接）与 `RAuthB318DualProofVerifier`（三项 B318 锚点 + 受信任 root）。
- Web adapter `experiments/p2_5_1_web_proof_adapter/`（`TrustedRuntime::verify`）与 Python `web/proof_cli.py`（`ProofCliRunner`）构成接口与调用链；请求字段 `b318_proof` / `_B318_FIELDS` 存在于 `web/proof_service.py`。
- 上述为**组合验证**（独立验证 + 公共输入绑定），**不是**单个聚合证明，也不是递归 SNARK：源码注释与 `P2_5_1_B_3_3_5_3_THREE_PROOF_VERIFIER.md:17` 明示"不聚合、不把一个证明嵌入另一个电路"。

#### B.3.3 协议与系统层缺口（未闭合，DESIGNED / MISSING / NOT_VERIFIED）

依据 `B_3_3_5_3_THREE_PROOF_VERIFIER.md §9/§10` 与 `C_0_END_TO_END_RELATION_CLOSURE.md:108-114`：

- Parent Signature / Ed25519 由 Host 边界提交外部验签，电路内不验证（B_3_3_2:14,276）。
- Publisher signature、Publisher key trust/directory、Registry authenticity 未实现。
- `map_epoch` freshness CAS、`ledger_state_version` CAS、`mapping_version` 回滚保护未实现。
- O2 SHA256 风格字符串到 field 的编码原像由 Host/Issuer 负责，不是 R1CS 证明。
- Executor / Journal 与三证明验证器的密码学锚点连接未实现。
- proof aggregation / recursive SNARK、四证明及以上聚合电路未实现。
- 生产 Rust 二进制与真实生产配置加载（C.2 B2.2 用 fake runner、未跑真实二进制）为 `NOT_VERIFIED`。
- soundness / ZK / anonymity 的形式化证明为 `NOT_CLAIMED`。

**核定结论**：B.3.1 电路关系层与 B.3.2 跨证明验证层均有可执行 VERIFIED 子集，B_3_3_1 之后的 binding 与组合验证工作真实存在，不能抹杀，也不能误归类为电路实现；"完整 R_auth"按 B.3.3 协议/系统层口径（信任链、验签、新鲜度、撤销、CAS、锚点、生产装配）衡量仍未闭合，记为 DESIGNED / MISSING，不是 NOT_IMPLEMENTED 一句话概括全部。这也正是 P6-B（Multi-Agent Groth16 Authorization Relation Closure）要按缺口拆小任务的依据。

---

## C. P5 实验究竟证明了什么

| 实验 | 直接支持的结论 | 范围限定 | 不能外推 |
| --- | --- | --- | --- |
| E1 | Setup / Prove / Verify 的密码学独立成本 | E1 目录 `20261211T034544Z-c33599e/`；测试 Setup/VK | 不代表 PC-1A 或 P2.5.1 生产电路的成本；不是 Groth16 通用性能结论 |
| E2 | 单 Agent Runtime 单次调用成本分解（Mode A，n=100） | `20261211T034629Z-c33599e/raw_e2.csv`；派生 Admission 含 2 个负值样本（min −1,478 µs），用整体均值分解 | 不是多 Agent 调用；`T_verify_cli` 含子进程启动与协议 IO，不等于 Groth16 数学核心 |
| E3 | 连续调用（k=1/10/50）成本变化；p50 差异 ≤0.7% | `P5_B_E3_REPORT.md:91,341`；串行、单机、warm | 未测并发/存储/端到端汇总；不外推到负载或机器变化 |
| E4 | 单机多进程、共享状态库在 c≤8 成功路径下的并发行为与瓶颈 | `P5_B_E4_REPORT.md:247-272`；单机/单库/成功路径/c≤8；900 次全成功 | **多进程并发 ≠ 多 Agent 授权协作**；不能支持"权限交集正确""委托链不可扩权""协作越权被阻止"；不覆盖全局并发安全、跨库 exactly-once、崩溃自动恢复、恶意 DB 篡改（§9） |
| E5 / E5-R1 | ExecutionStore 持久化路径增量；A2−A0 配对 mean 50,304.439 µs（n=300） | 三臂匹配、同 operation_id 配对、独立状态库；E5-R1 不采集正式测量前 DB 快照 | 不归因到具体 SQL 或磁盘操作；数据库逻辑增长/WAL 峰值 ≠ 物理写入放大；不外推大规模多机 |
| E6 | 单次调用分解 + 并发瓶颈定位；叶子均值之和 = E2E mean 35,225.175 µs，占比和 100% | Mode A：`T_verify_cli` 作为完整叶子；只读汇总 E1/E2/E4，不新增测量 | 不叠加 Verify Core（E1 的 `T_verify_core` 是独立微基准，不是 E2 内部叶子）；E2 与 E4 条件不同，只作机制解释，不合并分布；瓶颈定位不声称已精确分离锁等待 |

**核心红线**：E4 是多个进程共享同一个 `executions.db` 的并发压力测试，测的是吞吐/尾延迟与状态库一致性；它没有建立"多个具有不同权限的 Agent 协作完成 task"的模型，也没有运行委托链、权限交集或越权拦截的安全判据。因此 P5 全组数据**不能替代多 Agent 安全实验**，只能为论文提供性能与瓶颈证据。

---

## D. 论文候选定位

| 方向 | 主要贡献 | 现有证据基础 | 主要缺口 |
| --- | --- | --- | --- |
| PC-1A 延续路线 | 不变 ZK 授权关系之外的 Parent→Child Runtime 委托强制、信任边界会计、at-most-once 失败语义 | 冻结大纲/贡献映射/正文 V0；真实 HTTP + 故障注入 + 200 配对样本 + 42-case 混合矩阵；`CONTRIBUTION_EVIDENCE_MAP_V1.md` 多项 VERIFIED | 单跳（`path_depth=1`）；PI1 未接入 Runtime Gate；P-1/P-2B/P-3 阻塞；无 sink oracle；无第二机器与真实 ZKP 计时。是一条"证据已闭合、边界已声明"的路线，但贡献范围窄 |
| Multi-Agent + ZKP | 多主体授权关系、权限非扩张、预算约束、协作（joint/partition）与 Runtime 集成 | P2.5 完整模型与威胁模型；P2.5.1 真实 R_auth_core 子集 + R1/R2 PI1 Groth16 + 组合 verifier + 若干 binding 电路；P5 E1–E6 性能与瓶颈证据 | 完整多 Agent 安全实验缺失（无端到端越权/串通拦截数据）；信任链（Publisher 签名、Registry 真伪、epoch/CAS、撤销）与生产装配仍未实现；形式化 soundness/ZK/匿名性未声称 |

### D.1 推荐定位与理由

**推荐：以 Multi-Agent + ZKP 为主线，但按"分层贡献 + 明确非声称"组织，不把目标写成已实现结论；PC-1A 作为前期工作/系统基础，而非另起一篇重复论文。**

理由：

1. 用户已冻结的研究主线是 ZKP + Multi-Agent Authorization + Agent Runtime；P2.5/P2.5.1 提供了该主线最贴切的问题定义与真实电路子集证据，放弃它等于换题，本阶段不做这种决定。
2. 证据足以支撑一条**诚实分层**的论文：模型（P2.5）→ 最小关系与约束电路（R_auth_core、PI1 R1/R2、组合 verifier，均有真实 R1CS/Groth16 证据）→ Runtime 与 effect 基础（PC-1A、P5）。每层有可追溯的 VERIFIED 子集。
3. PC-1A 已有正文 V0，覆盖的是单跳委托与 Runtime 失败语义；把它并入"系统基础/前期工作"可避免重复，也保留其已冻结成果；不能因此认定它已覆盖多 Agent 目标。
4. 缺口是**具体的、可陈述的**：多 Agent 协作安全实验、信任链与生产装配、形式化性质。按 P6-A 的职责，应列出缺口而不是用更窄的 PC-1A 路线替换主线。

### D.2 需要补齐的证据缺口（供 P6-B/P6-C 与后续阶段参考，本阶段不执行）

- 多 Agent 协作安全实验：至少覆盖委托扩权、depth 重置、expiry 延长、scope union 冒充 intersection、子任务替换、串通 Agent 交换角色等攻击样本，并绑定到 R_auth_core/PI1 的可验证判据。
- 信任链闭合：Publisher 签名验证、Registry 真伪、map_epoch 新鲜度、ledger_state_version CAS、回滚保护、撤销/epoch 状态机（C.0 方向 A–D）。
- 生产装配：PI1 R3 runtime binding、层级 Allocation Ledger、Web API / Dashboard、Executor/Journal 与三证明验证器的密码学锚点。
- 若论文要声称隐私/匿名性/全局一致性/exactly-once，需要相应形式化或系统级证据；当前均 NOT_CLAIMED。

---

## E. 论文不能声称的内容

以下均无现有证据支持，论文中明确排除：

1. 形式化安全证明或无条件 soundness；ZK、匿名性、不可关联性的形式化结论（P2.5.1 多处 `NOT_CLAIMED`）。
2. 完整 R_auth 的**协议/系统层闭合**（凭据验签、信任链、epoch/新鲜度、撤销、Ledger CAS、O2 原像证明、Executor/Journal 锚点）、层级 Allocation Ledger、生产级部署（C.0:108-114；B_3_3_5_3 §9/§10）。注意这与已 VERIFIED 的电路约束子集（§B.3）是两个不同层面，不得混为一谈。
3. 多节点、分布式全局预算一致性、全局防重放、抗回滚（P2.5.0 §5、E4 §9、P2.5.1 C.0）。
4. 外部工具副作用 exactly-once、sink 层重复效果阻止（PC-1A `CONTRIBUTION_POSITIONING_V1.md:126,139-148`、PI1 README）。
5. 未经过实验验证的多 Agent 协作安全性：权限交集正确、委托链不可扩权、协作越权被阻止（P2.5.0 §7、P5 E4 §9）。
6. 把 CLI 验证耗时直接解释为 Groth16 数学核心耗时：Mode A 下 `T_verify_cli` 含子进程启动与协议 IO，E1 `T_verify_core` 是独立微基准（P5-A §7.3、E6 Mode A）。
7. 把单机并发结果外推为大规模多机系统性能（E4 §9、P5-A §9）。
8. 首个 ZK Agent 授权 / 首个委托 / 首个 Runtime 强制；生产延迟保证；全部 42 case 走真 HTTP/CLI（PC-1A `CONTRIBUTION_POSITIONING_V1.md:121-137`）。
9. PI1 的 R3 Runtime binding 已实现；无递归委托、无全局 nullifier、无预算状态证明、无外部 exactly-once（PI1 README 冻结边界）。
10. 把 E5 数据库逻辑增长/WAL 峰值解释为物理写入放大，或把 A2−A0 归因到具体 SQL/磁盘操作（E5-R1 §8）。
11. **不得仅凭 `RuntimeProofGate` 接口或"同一 `proof_runner` 被注入 `RuntimeExecutionService`"就声称三证明已完成生产集成**（§B.2 层次③④）：接口与装配代码路径为 VERIFIED，但生产 Rust 二进制与真实生产配置加载为 NOT_VERIFIED，opt-in 真实 E2E 结果仅为 REPORTED 且独立审查 NOT_VERIFIED。
12. **不得仅凭独立 `/proofs/verify` HTTP 端点通过就声称三证明贯穿 Runtime 主路径**（`server.py:828-834`）：该端点与主路径 Gate 是并列的调用链，共享 runner 但不是同一证据；主路径贯穿需 `proof_bundle` 经 Admission→Reserve→Complete 的 E2E 证据（§B.2 层次⑤）。
13. **不得把三证明组合验证描述为单个聚合证明或递归证明**：`O2RAuthB318ThreeProofVerifier` 是三份独立 Groth16 proof 各自验证 + 6 项跨证明公共输入相等检查，另有 1 项 `resource_edge_root_commit` 对受信任 ResourceEdgeRoot commitment 的比较（属证明对外部信任锚点核验，不是第七项跨证明等式）；源码与 `B_3_3_5_3_THREE_PROOF_VERIFIER.md:17` 明示不聚合、不递归、不把证明嵌入另一电路（§B.3.2）。
14. **不得把 P5 单次 invocation（单次调用）数据描述为 Multi-Agent 三证明性能数据**：E1–E6 为单 Agent、测试 Setup/VK、单机单库（§A.4、§C），`T_verify_cli` 含子进程启动与协议 IO，不等于三证明密码学核心，也不是多 Agent 协作负载。
15. 不得把"三证明集成到单 Agent Runtime 主路径"写成"Multi-Agent 协作授权已贯通"：前者是组件/装配层证据，后者需要权限交集、委托扩权拦截、协作越权样本等端到端安全实验（§D.2、§B.2）。

---

## F. P5 报告数字勘误

E6 正文有两处轻微显示误差；以权威聚合 CSV `results/p5/20261211T075537Z-31d5e0a-e6-aggregate/e6_single_agent_breakdown.csv` 为准，后续论文引用使用修正值：

| 指标 | 字段 | E6 报告值（误） | 权威 CSV 值（准） |
| --- | --- | --- | --- |
| `T_verify_cli` | min | 12,204.600 µs | **12,204.500 µs** |
| `T_reserve_excl` | p50 | 5,492.600 µs | **5,492.800 µs** |

其余统计（mean、SD、max、p95、p99、占比）以同一 CSV / `e6_summary.json` 为准。本阶段仅记录勘误，不重新打开 E6，不修改 `reports/P5_B_E6_REPORT.md` 或任何历史实验数据。

---

## 交付与验收

- 本文件首次在 P6-A（`research/p6-a-paper-scope-evidence-map`，提交 `ac63f237…`）新增；P6-A-R1 在 `research/p6-a-r1-evidence-clarification` 窄修订同一文件，补充两处口径澄清（顶部说明、§A.3、§B 表 Runtime 行、§B.1、新增 §B.2/§B.3、§E 第 2 条）。
- 本轮 P6-A-R2 在 `research/p6-a-r2-runtime-evidence-clarification` 二次窄修订同一文件：顶部 R2 说明、§B 状态标签（新增 `NOT_VERIFIED`）、§B 表 Runtime 行、§B.2（改为五层证据拆分）、§B.3（改为 B.3.1 电路关系层 / B.3.2 跨证明验证层 / B.3.3 协议系统层缺口）、§E 第 11–15 条。
- 未修改：`main`、既有论文正文/大纲/冻结贡献映射、生产代码、电路、Schema、Runtime、P5-A 协议、E1–E6 报告与结果目录。
- 未重跑 E1–E6、P2.5、P5、P6-A 的任何历史实验，未新增 Benchmark，未启动 P6-B/P6-C；全部澄清由只读源码/测试/历史报告核查得出。
- 所有重要结论均可追溯至本文标注的具体文件/行、测试、原始或聚合数据路径。

### R2 修订记录

```text
Parent SHA: e6f6710ec217beab085e6e4436451bd318b54f23
Parent Tree: 06ee701746b67c63d57a7d48dcdc0590e6237d39
Revision: Runtime 集成口径与 verifier 分类澄清（五层证据拆分 + 电路/跨证明验证分列）
Scope: DOCS ONLY — 唯一修改文件 research/p6/P6_A_SCOPE_AND_EVIDENCE_MAP.md
Historical experiments: NOT RERUN
Source code (src/ web/ experiments/): NOT MODIFIED
Baseline: 新隔离克隆 D:\Research\recovery\online-agent-budget-lab-p6-a-r2（fsck --full 退出码 0）
```

**状态：P6-A-R2 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，等待独立审查；不自动启动 P6-B。
