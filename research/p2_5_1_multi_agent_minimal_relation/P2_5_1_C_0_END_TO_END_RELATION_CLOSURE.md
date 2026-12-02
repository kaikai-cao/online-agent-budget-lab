# P2.5.1-C.0 — End-to-End Relation Closure & Web System Contract Baseline

> C.0-R1 修订：本文件在 `P2.5.1-C.0-R1` 中做契约信任边界修正（基线 `02b423caa6de481a9a01db85bd5998b99f1909c5`，分支 `p2-5-1-c-0-r1-web-contract-trust-fix`）。保留 C.0 全部源码审查结论，新增第 5.1 节 C.1 Trusted Root Adapter 实施约束与信任边界链路。本轮仍不修改任何电路、验证器或 Host bridge。
>
> C.0-R2 修订：本文件在 `P2.5.1-C.0-R2` 中只修复三处契约一致性问题（基线 `215ce1ccae5430158a880d7bc8de1affa43b0a3f`，分支 `p2-5-1-c-0-r2-contract-consistency`）：ResourceEdgeRoot 三个 u64 字段的 API 表示、ProofBundle 生命周期状态机、trusted root commitment 的条件必填。新增第 5.2 节；第 5.1 节 C.1 约束保持不变。本轮不修改任何电路、验证器、Host bridge、Cargo 文件或实现代码。

## 0. 基线、范围与证据口径

- 仓库：`kaikai-cao/online-agent-budget-lab`
- C.0 原始基线：`91026d9850337416cf73d92391eec3d83924932c`
- C.0 基线父提交：`bb764e0d33eb30a9f1bb9a1421146a1a4fb9da9f`
- C.0 原始分支：`p2-5-1-c-0-e2e-relation-web-contract`
- C.0-R1 基线：`02b423caa6de481a9a01db85bd5998b99f1909c5`
- C.0-R1 分支：`p2-5-1-c-0-r1-web-contract-trust-fix`
- C.0-R2 基线：`215ce1ccae5430158a880d7bc8de1affa43b0a3f`
- C.0-R2 分支：`p2-5-1-c-0-r2-contract-consistency`
- 本阶段只做源码级审查与契约设计，不修改任何 R1CS 电路、proof verifier、Host bridge、Cargo 文件或已冻结实验代码，也不实现 Web MVP。

本文所有“已实现”判断均来自当前 worktree 中实际源码；研究设计文档只用于识别计划项，不能替代实现证据。凡仓库中没有对应类型、函数、状态转换或验证路径的关系，一律记为 `NOT IMPLEMENTED`。

## 1. 端到端源码审查结论

### 1.1 Agent 委托、Scope 与凭据链

- R_auth 主电路在 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs` 中通过 `ScopeVar::commit`、`ScopeVar::enforce_well_formed`、`ScopeVar::enforce_subset_gated`、`CredentialVar::commit`、`enforce_state_transition` 和 delegation edge 约束实现：
  - 父凭据 commitment 与上一跳凭据 commitment 相等；
  - 父/子 agent commitment 与凭据 subject 对齐；
  - op/target/resource/role 子集的位级非扩张；
  - path depth、remaining depth、max depth、expiry、policy_version、single-op cost cap 的父子单调关系；
  - active 前缀闭合与终端凭据选择。
- native 对应符号在 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs`：`Scope`、`DelegationState`、`Credential`、`DelegationEdge`、`scope_commit_native`、`credential_commit_native`、`root_authorization_commit_native`、`valid_chain_with_depth`。
- 边界：电路只验证 commitment 自洽，不验证 Issuer 签名、撤销状态、Registry 身份或“当前时间是否过期”。`expiry` 只有父子单调递减与 u64 范围，没有时间输入。

### 1.2 Task / Assignment / Request Body / O2

- R_auth 在 `circuit.rs` 中重算：
  - `request_ref_calc`（`request_ref_native`，15 输入 Poseidon）；
  - `o2_request_commit_calc`（`o2_request_commit_native`）；
  - `op_digest_calc`（`o2_op_digest_native`）；
  - `o2_edge_binding_commit_calc`（`o2_request_edge_binding_commit_native`）；
  - `subtask`、`assignment`、`task` 承诺链。
- `RequestOpeningWitness.expected_request_ref` 只是期望 witness，不进入 Poseidon 原像；电路用 `enforce_equal` 强制它等于结构化字段重算值。
- O2 AC-1 在 `experiments/agent_iam_zkp_ac1/src/ac1_circuit.rs` 中证明身份、属性、holder、authorized op/target、approval digest、request_commit、op_digest 和 nullifier，但 `request_ref` 与 `approval_digest_fr` 是 private witness；O2 不重算结构化 Request Body，也不证明 SHA256/canonical JSON 原像。
- 三证明验证器把 O2.PI[1]/[2]/[3] 与 R_auth.PI[7]/[8]/[9] 比较，因此“结构化请求 → O2 request_commit”的绑定是通过 R_auth 重算 + 跨证明 commitment equality 达成；不能表述为“O2 电路单独证明了完整结构化请求”。

### 1.3 ResourceEdgeMap、B318 与三证明

- R_auth 在 `circuit.rs` 中实现 ResourceEdgeMap leaf、8 层 Merkle 路径、RootCommit 和 R_auth.PI[12] `expected_resource_edge_root_commit` 的相等约束。native 对应：`resource_edge_leaf_native`、`resource_edge_node_hash_native`、`resource_edge_empty_leaf_native`、`resource_edge_root_commit_native`、`ResourceEdgeMapTree::path_for`、`build_resource_edge_map`。
- 原始 edge 排序、去重、ID→Fr 碰撞检查和状态字段合法性由 `experiments/p2_5_1_b3_host_boundary/src/lib.rs` 的 `normalize_edge_set`、`normalize_edge_set_with_mapper`、`validate_edge` 完成，不在 R1CS 内。
- B318 主电路是 `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` 的 `O2RequestBoundMembershipCircuit`，通过 `enforce_allocation_commitments_from_vars`、`enforce_request_bound_membership_from_vars`、`enforce_o2_request_edge_binding_from_vars` 把 allocation state、成员边和 O2 edge binding 绑到同一组 witness。
- `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs` 中 `O2RAuthB318ThreeProofVerifier` 持有独立 `o2_pvk`、`r_auth_pvk`、`b318_pvk`，`ThreeProofBundle` 不接受 bundle 自带 VK。验证顺序固定为：
  1. O2 proof；
  2. R_auth proof；
  3. B318 proof；
  4. O2→R_auth：request_commit、policy_version、op_digest；
  5. R_auth→B318：allocation_state_commit、o2_request_commit、o2_edge_binding_commit；
  6. `check_resource_edge_root_commit` 比较 trusted root。
- trusted root 目前只是调用方传入的 `Fr` 与 R_auth.PI[12] 的裸相等；`resource_edge_root_record_signature_message` 只构造签名字节，源码中没有验签器、RootRecord 类型、Registry 查询、epoch freshness、CAS 或 rollback protection。

### 1.4 Ledger、Executor、Journal 与恢复

- P2.5.1 的层级 Allocation Ledger（reservation / commit / release、allocation tree、state_version CAS）在当前仓库中 `NOT IMPLEMENTED`，仅见 `research/p2_5_1_multi_agent_minimal_relation/BUDGET_ALLOCATION_AND_CONCURRENCY.md` 设计。
- 已有 D10 消费账本：`src/online_budget/coordinator.py` 的 `OnlineBudgetCoordinator.consume` 使用 SQLite `BEGIN IMMEDIATE` 和 lease used_count CAS；已有 D11 私有预算状态 CAS：`experiments/d11_3_c_coordinator/src/state_store.rs` 的 `StateStore::cas_commit` 与 `StateTransitionCircuit`。二者都不是 P2.5.1 层级 Allocation Ledger，也没有接入三证明锚点。
- Executor 侧已实现一次性 dispatch capability（`src/online_budget/executor.py::_DispatchCapability`、`_dispatch_and_seal`）、v2 authorization digest（`executor_authorization.py::verify_executor_authorization`）、exact argument binding（`tool_binding.py::build_tool_call_binding`、`arguments_digest`）、signed receipt（`execution_receipts.py::verify_execution_receipt`）。
- Journal 已实现 `AuthorityJournal`、`JournalService`、`validate_result_receipt`、`IdempotencyStore` 与 `judge_g2_state` 恢复路径。源码和文档明确：receipt 只证明签名来源与字段一致，不证明外部工具实际执行；Journal 不是执行真实性证明者；不声称跨库原子性或全局 exactly-once。

## 2. 端到端关系矩阵

“当前实现位置”均为相对仓库根目录的实际源码路径与符号。

| 关系编号 | 关系名称 | 输入字段 | 当前实现位置 | R1CS 约束 | Host 约束 | 外部信任依赖 | 当前缺口 | 建议实现 |
| ---- | ---- | ---- | ------ | ------- | ------- | ------ | ---- | ---- |
| R01 | Parent → Child delegation | parent/child credential、parent/child agent、active chain | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs`：`generate_constraints`、delegation edge checks；`src/native.rs`：`DelegationEdge`、`Credential`、`credential_commit_native` | 已实现：父凭据链接、agent subject 对齐、active 前缀闭合 | 无生产路径额外检查 | Issuer commitment 与凭据真实性 | Issuer 签名/撤销未接入；完整 R_auth 仍未声称 | 增加 Credential/Issuer Registry 验签与撤销检查输出可信 commitment |
| R02 | Scope non-expansion | op、target、resource、role 位集 | `src/circuit.rs`：`ScopeVar::enforce_subset_gated`、`ScopeVar::enforce_well_formed`；`src/native.rs`：`scope_commit_native` | 已实现：位级子集、resource 成员唯一性 | 无 | 枚举域冻结 | 无策略语义解释；expiry 无时间输入 | 若需时间/策略语义，新增 trusted epoch/time anchor，不直接塞入现有 R1CS |
| R03 | Credential commitment | subject、parent cred、scope、state、issuer、epoch、nonce | `src/circuit.rs`：`CredentialVar::commit`；`src/native.rs`：`credential_commit_native`；`experiments/agent_iam_zkp_iam_integration/src/attribute_authority.rs`：`AttributeAuthority` | 已实现：Poseidon commitment 与 delegation link | Host 侧 `verify_signature` 可验证属性凭据签名 | Attribute Authority / Issuer key | R_auth 电路不验签；issuer_commitment 是不透明标量 | 把验签结果作为 trusted issuer commitment 输入 Host 授权门 |
| R04 | Task/Subtask/Assignment binding | root_task、subtask、assignment、selected credential、exec agent、nonce | `src/circuit.rs`：`task_commit_native`、`assignment_commit_native`、`subtask_commit_native` 重算；`src/host.rs`：`check_root_task_pin`、`parent_task_assignment_message` | 已实现：三层承诺链与 PI 相等 | `check_root_task_pin` 存在，但当前生产验证器未调用 | 根任务 pin 配置 | 生产验证路径缺少 root task pin 接入 | 在 Web Authorization Service 中显式检查 pinned task/assignment，并记录状态 |
| R05 | Request body binding | task、assignment、child cred、exec agent、allocation、op、target、resource、edge、args、cost、nonce、anchor | `src/native.rs`：`request_ref_native`、`o2_request_commit_native`、`o2_op_digest_native`、`refresh_request_bindings_native`；`src/circuit.rs`：`request_ref_calc` 等 | 已实现：R_auth 内从结构化字段重算 request_ref/op digest | Host 负责字段规范化 | canonicalization 版本 | SHA256/canonical JSON 原像不在 R1CS；O2 不单独重算结构 | 保持 R_auth 为结构权威，新增 native/gadget 一致性测试与 Host canonicalization 记录 |
| R06 | O2 authorization binding | request_ref、rho_req、op、target、authorization、approval、nullifier | `experiments/agent_iam_zkp_ac1/src/ac1_circuit.rs`：`Ac1Circuit`；`src/ac1_public_inputs.rs`：`Ac1PublicInputs`；`experiments/agent_iam_zkp_iam_integration/src/authorization.rs`：`run_gate` | 已实现：AC-1 身份/批准/op/target/request/op digest/nullifier；request_ref 为 opaque witness | Host `run_gate` 比较 PI、验签、消费 nullifier | Issuer approval、holder secret、NullifierStore | SHA256 原像、签名、撤销不在电路；approval_tag/nullifier 不参与三证明锚点 | 若需要，新增 approval/nullifier 跨证明状态检查；不要声称 O2 单独证明结构请求 |
| R07 | ResourceEdge membership | allocation_state、selected_edge_id、resource_commit、mapping_version、siblings、directions | `src/circuit.rs`：`resource_edge_leaf_calc`、Merkle loop、`cur.enforce_equal`；`src/native.rs`：`resource_edge_leaf_native`、`ResourceEdgeMapTree::path_for`；`experiments/p2_5_1_b3_host_boundary/src/lib.rs`：`normalize_edge_set` | 已实现：leaf、路径、root 重算 | Host 负责排序、去重、状态字段校验 | 无 | 跳过 Host boundary 的调用方会失去规范化保护 | Web ResourceEdgeMap Service 必须只接受规范化 edge set |
| R08 | ResourceEdge root authenticity | resource_edge_root、allocation、mapping_version、map_epoch、ledger_state_version、publisher_commitment | `src/native.rs`：`resource_edge_root_commit_native`、`ResourceEdgeMapWitness`；`src/host.rs`：`resource_edge_root_record_signature_message`、`check_resource_edge_root_commit`；`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`：`verify_three_proof` | 仅证明 RootCommit 自洽并绑定 PI[12] | 仅裸字段相等 | Publisher signature、Registry、epoch freshness、rollback | 全部外部信任项 `NOT IMPLEMENTED`；无 RootRecord 类型/验签 | 下一阶段优先实现 Trusted Root Adapter（见第 4 节） |
| R09 | Allocation state binding | account state、edge set、allocation_id、allocation_state_commit | `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs`：`enforce_allocation_commitments_from_vars`；`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`：R_auth.PI[10] ↔ B318.PI[0] | 已实现：B318 重算 allocation commit；三证明比较 | 无生产 Host 账本新鲜度检查 | Ledger current state | 电路不知道该 commit 是否为当前账本值 | C.2 接入可信 AllocationRecord commitment 与版本比较 |
| R10 | Ledger freshness / CAS | allocation_id、expected_version、current_version、ledger_state_version | `src/online_budget/coordinator.py`：`OnlineBudgetCoordinator.consume`；`experiments/d11_3_c_coordinator/src/state_store.rs`：`StateStore::cas_commit`；`experiments/d11_3_b_state_transition/src/state_transition.rs`：`StateTransitionCircuit` | D11 私有状态转换有 Halo2 约束；P2.5.1 Allocation Ledger `NOT IMPLEMENTED` | D10/D11 CAS 为 Host/SQLite 串行化 | 账本当前状态、Monotonic anchor | D9/D11 账本不是 P2.5.1 allocation tree，未接入三证明 | 定义 AllocationRecord v1、CAS 接口与 trusted allocation commit |
| R11 | Concurrent allocation consistency | version、operation_id、reservation/commit/release | `experiments/d11_3_c_coordinator/tests/concurrency.rs`；`tests/test_online_coordinator_adversarial.py` | P2.5.1 allocation tree `NOT IMPLEMENTED` | SQLite `BEGIN IMMEDIATE`、CAS 失败重试已实现于 D10/D11 | 单节点 DB 提交顺序 | 无跨库原子性、无层级分配并发模型 | 在 C.2 中加入并发负例与幂等语义，但不声称 exactly-once |
| R12 | Executor capability binding | binding_digest、budget receipt digest、executor identity、authorization digest | `src/online_budget/executor.py`：`_DispatchCapability`、`_dispatch_and_seal`；`executor_authorization.py`：`verify_executor_authorization`、`executor_admission_digest` | `NOT IMPLEMENTED` | 已实现一次性 capability 与 v2 authorization | Executor key、Issuer/Gateway authorization | 未与 R_auth/B318 proof anchor 绑定；holder 证明不在授权对象内 | C.3 把 authorization digest 加入ExecutionReceipt/Journal 绑定 |
| R13 | Exact argument binding | tool_name、schema_hash、arguments_digest、canonicalization_version | `src/online_budget/tool_binding.py`：`build_tool_call_binding`、`arguments_digest`、`snapshot_arguments`；`executor.py::prepare_tool_call` | `NOT IMPLEMENTED` | 已实现：dispatch 前重算 arguments_digest | canonicalization version | Coordinator 只处理 opaque request_digest，不做参数语义证明 | 在 Executor Gateway API 中展示 arguments_digest 与 mismatch 负例 |
| R14 | Execution receipt binding | executor_id、operation_id、binding_digest、result_digest、signature | `src/online_budget/execution_receipts.py`：`verify_execution_receipt`；`receipt_chain.py`：`build_online_receipt_chain`；`journal_receipt_validator.py`：`validate_result_receipt` | `NOT IMPLEMENTED` | 已实现：Ed25519 验签、字段一致、receipt chain | Executor signing key | 只证明 receipt 来源/一致性，不证明工具真实执行 | 前端状态必须显示 “Receipt Signed”，不得显示 “Executed Proven” |
| R15 | Journal INTENT → RESULT | operation_id、phase、payload_digest、prev_digest、seq、executor_id | `src/online_budget/journal.py`：`AuthorityJournal`、`verify_integrity`；`journal_service.py`：`JournalService`；`journal_idempotency.py`：`IdempotencyStore` | `NOT IMPLEMENTED` | 已实现：签名链、checkpoint、RESULT 跟 INTENT、幂等 | Journal service key、ACL、文件完整性 | 无跨库原子性；管理员级 DB+密钥回滚无法抵抗 | Journal API 只展示 Recorded/Integrity OK，不展示执行真实性 |
| R16 | Recovery / replay protection | operation_id、nullifier、state_version、G2 state、journal head | `src/online_budget/journal_backed_executor.py`：`judge_g2_state`、`recover_result_from_entry`；`e1_runtime.py::_recover_submit`；`experiments/d11_3_c_coordinator/src/state_store.rs`：`cas_commit_e1`；`tests/replay.rs` | `NOT IMPLEMENTED` | 已实现：本地三态恢复、幂等返回、crash before/after commit 测试 | DB 快照、Journal 文件、服务身份 | 无全局 monotonic anchor；整库回滚不可检测；无跨库 exactly-once | C.4 暴露 recovery state，并明确 NOT IMPLEMENTED 边界 |

## 3. 当前闭合状态

### 3.1 已由 R1CS 约束或跨证明 commitment equality 闭合

- Parent → Child delegation 的凭据链接、scope 非扩张、depth/expiry/cap 单调关系。
- Task / Subtask / Assignment 承诺链。
- 结构化 Request Body → `request_ref` → `o2_request_commit` / `o2_op_digest` 的 R_auth 重算，以及通过三证明验证器与 O2 的 commitment equality。
- ResourceEdgeMap leaf、Merkle path、RootCommit 自洽与 PI[12] 绑定。
- B318 allocation state、membership 与 O2 edge binding 的重算。
- O2→R_auth 和 R_auth→B318 六个跨证明锚点的独立 proof verification + field equality。

### 3.2 仅由 Host 或外部组件保证

- Edge set 规范化：Host `normalize_edge_set`。
- O2 approval、credential issuer、nullifier consumption：Host `run_gate` / `NullifierStore`。
- Ledger CAS：D10/D11 Host/SQLite，不是 P2.5.1 allocation tree。
- Executor capability、exact arguments、receipt、Journal INTENT/RESULT 和恢复状态：Python Host/Executor/Journal 实现。

### 3.3 明确未实现

- ResourceEdgeRootRecord 类型、Publisher signature verification、Registry authenticity、map_epoch freshness、ledger_state_version CAS、rollback protection。
- P2.5.1 层级 Allocation Ledger 的 reservation/commit/release 与 allocation tree CAS。
- O2 电路内 SHA256/canonical JSON 原像证明。
- Executor / Journal 与三证明验证器的密码学锚点连接。
- 全部 Web API、Web 数据服务与 Verification Status Dashboard。

## 4. 最小端到端闭合方案与优先级

### 4.1 方向 A：O2 结构化请求原像约束

- 安全问题：O2 自身的 `request_ref` 是不透明 witness，单独看 O2 proof 不能说明其来自结构化请求字段。
- 当前攻击者缺口：如果只验证 O2 proof，攻击者可声称任意 `request_ref` 对应的批准；当前三证明路径通过 O2.PI[1] == R_auth.PI[7] 已把 commitment 绑到 R_auth 的结构化重算，因此该缺口在组合路径中部分缓解，但 O2 单证明仍未闭合。
- 建议：短期保持“R_auth 为结构化请求权威 + 跨证明 commitment equality”的架构，不急于把全部结构化字段塞进 O2；长期若需要 O2 单证明可独立闭合，再新增字段 witness 与原像约束。
- 是否新增公开输入：短期不需要；长期可能需要 `request_ref` 或结构 commitment PI。
- 成本：短期为 0；长期增加 O2 witness 和约束。
- 正/负例：R_auth request body 字段变化后 O2.PI[1] 不再相等；有效 O2 替代 proof 触发 request mismatch。
- 闭合判据：证明系统能回答“O2 request_commit 是否来自被接受的结构化请求”，而不是仅来自 opaque witness。

### 4.2 方向 B：ResourceEdgeMap root 的签名与 epoch 信任链（最高优先级）

- 安全问题：当前 trusted root 是调用方传入的 `Fr`，攻击者可构造自洽 root witness 并通过 R1CS；fixture 还直接从被验证 PI 复制 trusted root，形成循环信任。
- 当前攻击者缺口：伪造 Publisher root、选择旧 epoch、回放旧 ledger_state_version、替换 publisher commitment。
- 建议新增关系：Trusted Root Record → verified root commitment → `trusted_resource_edge_root_commit`。
- 保证方：R1CS 继续证明 RootCommit 自洽；Host/Registry 验证 Publisher 签名、publisher key、map_epoch monotonic、ledger_state_version 不回退；验证器继续只做 field equality。
- 是否新增公开输入：第一阶段不需要；继续复用 R_auth.PI[12] 与 `trusted_resource_edge_root_commit`。
- 是否新增 commitment：复用 `resource_edge_root_commit`；新增签名验签结果与 trusted key id 的审计记录。
- 成本：无电路成本；增加 Host 验签和 Registry 查询。
- 正/负例：有效签名 root、无效签名、未知 publisher、过期 epoch、回退 version、同形状不同字段 root、trusted root 与 PI[12] mismatch。
- 闭合判据：三证明验证器收到的 trusted root 必须来自可验证签名的 RootRecord，且 epoch/version 检查通过；不再从被验证 proof 自己复制 trusted 值。

### 4.3 方向 C：Ledger freshness / CAS 与证明锚点

- 安全问题：B318/R_auth 的 allocation_state_commit 只是承诺，电路不知道当前账本值；D10/D11 CAS 与 P2.5.1 allocation tree 未连接。
- 当前攻击者缺口：使用旧 allocation state commit、重复 reservation、并发分配双花。
- 建议：定义 AllocationRecord v1，包含 allocation_id、state_commit、version、status、owner、epoch；提供 CAS commit API；输出 trusted allocation_state_commit 给验证器，与 R_auth.PI[10]/B318.PI[0] 比较。
- 保证方：R1CS 保持 allocation commit 自洽；Ledger Host/DB 保证版本与并发；验证器做 field equality。
- 是否新增公开输入：第一阶段不需要；复用现有 PI[10]/B318.PI[0]。
- 成本：新增 DB/API，不增加电路 witness。
- 正/负例：同 version 并发只一个成功；stale version 拒绝；reservation commit/release 状态转换正确；proof allocation commit 与 trusted record mismatch 拒绝。
- 闭合判据：Web 状态中的 `Ledger State Fresh` 与 `Allocation CAS Committed` 只能由真实 CAS 结果点亮。

### 4.4 方向 D：Executor capability 与 Journal receipt 绑定

- 安全问题：授权证明、预算消费、工具执行、Journal 记录目前通过不同栈连接，缺少统一 proof/operation anchor。
- 当前攻击者缺口：把已签名 receipt 误认为真实外部执行；把 Journal INTENT 误认为已执行；跨库回滚导致重复执行。
- 建议：把 operation_id、binding digest、executor authorization digest、receipt digest、journal INTENT/RESULT entry digest 纳入统一的 ExecutionAuditBundle；Web 只展示分层状态。
- 保证方：Executor 保证 capability 一次性；Journal 保证记录链与幂等；外部 replay/rollback 防护仍需独立 monotonic anchor。
- 是否新增公开输入：不建议进入现有三个 zk circuit；如未来需要密码学绑定，再设计新的 receipt commitment 与 relation。
- 成本：Host/数据模型成本；无当前电路成本。
- 正/负例：arguments mismatch、authorization version mismatch、receipt from wrong executor、RESULT before INTENT、same key different payload、journal divulgation。
- 闭合判据：前端能区分 `Executor Authorized`、`Receipt Signed`、`Journal INTENT Recorded`、`Journal RESULT Recorded`，且各项来自独立检查结果。

### 4.5 优先级与依赖

1. **C.1（先做）**：ResourceEdgeRootRecord verification & trusted root adapter。原因：它是当前三证明路径中唯一直接进入验证器的外部值，但验证器对它的来源零检查；风险最高且不要求改电路。
2. **C.2**：AllocationRecord / Ledger freshness & CAS adapter。原因：allocation commit 是 R_auth/B318 已存在的关键锚点，接入可信账本后能直接提升端到端状态语义。
3. **C.3**：Executor / Journal audit bundle。原因：实现面广，但应按已验证的 root/allocation anchor 展开，避免先做 UI 再补证据。
4. **C.4**：O2 structured-request 单证明闭合评估。原因：组合路径已部分闭合，单独重做 O2 电路代价最高，应在外部信任链和账本锚点稳定后再决定是否值得。

不得为了“全部进电路”而把 Registry、Ledger、Executor 或 Journal 的整体状态塞进现有 R1CS。正确模式是：外部组件产生可验证的 commitment、签名、版本号和状态锚点；验证器只做最小 field equality；Web 只展示真实检查过的状态。

## 5. 下一阶段第一项代码实现任务

建议下一阶段立即实现：

**C.1 — ResourceEdgeRootRecord Trust Adapter（Host-only，无电路改动）**

最小范围：

- 新增 RootRecord 数据结构与解析，字段至少包含 `domain`、`schema`、`resource_edge_root`、`allocation_state_commit`、`mapping_version`、`map_epoch`、`ledger_state_version`、`publisher_commitment`、`publisher_key_id`、`signature`。
- 复用 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs::resource_edge_root_record_signature_message` 生成待签消息。
- 实现 Publisher key registry 查询与 Ed25519 验签。
- 实现 `map_epoch` 单调/最大陈旧度检查，`ledger_state_version` 可信上界检查。
- 输出 `trusted_resource_edge_root_commit` 给 `O2RAuthB318ThreeProofVerifier`，不再从被测 PI 复制。
- 负例必须覆盖：invalid signature、unknown publisher key、stale epoch、rollback version、malformed u64、signature message field reorder、PI[12] mismatch、同形状不同字段 root。
- 不改变三个 Verifier API 的证明验证顺序，不新增 R_auth PI，不改 Groth16 电路。

闭合判据：三证明验证器中 trusted root 的来源可追溯到已验签 RootRecord；所有负例都被明确拒绝；Web Dashboard 的 `Trusted Root Matched` 只能在该适配成功后点亮。

### 5.1 C.1 Trusted Root Adapter 实施约束（C.0-R1 固化）

以下约束是 C.1 的最小设计边界，由 C.0-R1 固化，C.1 实现不得放宽。所有引用的源码符号均在当前 worktree 中核对过，位于 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs` 与 `src/native.rs`。

**C1. Domain / Schema**

- 冻结常量分两层，不得混用：
  - 签名字节层（`host.rs`）：`D_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE = b"P2_5_1_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_V1"`、`RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_SCHEMA: u32 = 1`。
  - RootCommit Poseidon 层（`native.rs`）：`D_RESOURCE_EDGE_ROOT_COMMIT = "P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1"`、`RESOURCE_EDGE_ROOT_SCHEMA: u64 = 1`。
- C.1 必须解析 RootRecord 自带的 `domain`/`schema`，与签名字节层冻结常量逐一比对；未知或不等的 domain/schema 一律拒绝信任。
- 不允许忽略记录中的 domain/schema、再用固定常量直接构造消息验签；否则记录中的 domain/schema 被篡改仍可能通过验签。
- 签名消息编码必须复用 `resource_edge_root_record_signature_message` 的既有格式：`ASCII(domain) || 0x00 || schema_u32_le || resource_edge_root_fr_le_32 || allocation_state_commit_fr_le_32 || mapping_version_u64_le_8 || map_epoch_u64_le_8 || ledger_state_version_u64_le_8 || publisher_commitment_fr_le_32`。在没有版本迁移设计前不得改变该格式。
- 验签成功后，仍须用 `resource_edge_root_commit_native` 按 RootCommit 层常量重算 commitment，并与 R_auth.PI[12] 比较；两层 domain/schema 各自独立校验。

**C2. u64 规范化编码**

- 适用字段：`mapping_version`、`map_epoch`、`ledger_state_version`。
- 必须拒绝负数、非整数、超出 `u64` 范围、溢出以及非规范化编码（同一逻辑值必须得到唯一编码）。
- 编码口径：Fr 字段 `fr_le_bytes` 为 32 字节小端；u64 字段为 8 字节小端（`to_le_bytes`）；schema 为 `u32` 小端 4 字节；domain 为 ASCII 字节后接 `0x00`。签名验证与 RootCommit 计算必须使用同一规范化字段值，不得一处用原值、另一处用转换值。
- 优先复用 `host.rs::scalar_to_u64` 与 `resource_edge_root_record_signature_message` 的既有规范化逻辑；该函数以 `ResourceEdgeRecordEncodingError::NonU64Field(field)` 拒绝高 24 字节非零的非 u64 输入。不得重复发明第二套编码。

**C3. Publisher Key Registry**

- 可信配置来源必须是服务端配置或签名的 registry 快照，不能以 RootRecord 自带的 publisher key 作为可信公钥来源。
- 必须维护 `publisher_key_id → 公钥` 的显式绑定，并记录每个 key 的 `ENABLED` / `DISABLED` / `REVOKED` 状态与有效期。
- 未知 key、已撤销 key、过期 key 一律拒绝信任，即使签名字节在数学上有效。
- 必须定义 key rotation：新 key 生效时间、旧 key 停止签署新记录的时间点，以及历史记录仍可用旧 key 验证的截止策略； rotation 规则本身也必须来自可信 registry，不由记录自述。
- C.1 阶段只要求查询与拒绝策略可验证；若当前仓库没有可信 registry 实现，须记为 `NOT IMPLEMENTED`，不得用硬编码公钥伪装成 registry。

**C4. Freshness / Rollback**

- 必须明确 `map_epoch` 的单调作用域（全局还是按 publisher/resource）与接受规则：只接受严格大于可信上界的新 epoch，拒绝旧 epoch。
- 必须明确 `mapping_version` 的更新语义，以及它与 epoch 推进的关系；同一 epoch 下重复记录须定义为幂等（相同内容）或冲突（不同内容），冲突拒绝。
- `ledger_state_version` 必须与 allocation state 关联并有可信上界检查；在 C.2 Allocation Ledger 接入前，此项记为 `NOT IMPLEMENTED`，不得假装已有账本绑定。
- 必须处理旧 epoch、旧版本、冲突版本的拒绝路径。
- 服务重启后必须从可信持久化锚点恢复 freshness 状态，不能仅依赖进程内最大 epoch；普通数据库读取不自动提供防回滚保证，数据库整体回滚时进程内状态会一起回滚。
- 若当前系统还没有可信持久化锚点（如 append-only 签名日志、外部单调服务或硬件单调计数），此项记为 `NOT IMPLEMENTED`，并提出可验证的后续实现方案，不得宣称已完成 anti-rollback。

**C5. 输出契约 `VerifiedRootRecord`**

- C.1 adapter 的唯一成功输出是 `VerifiedRootRecord`；其构造只能发生在完整验证流程成功之后（canonical parsing、domain/schema 校验、publisher key 查找、Ed25519 验签、epoch/version freshness、rollback 检查全部通过）。
- 至少携带：`root_record_id`、`trusted_root_commitment`、`domain`/`schema`、`publisher_key_id`、`mapping_version`、`map_epoch`、`ledger_state_version`、`verification_timestamp`、`freshness_decision` 与 `trust_status`。
- 不允许调用方直接构造一个可被三证明验证器接受的 `VerifiedRootRecord`。若 Rust 类型系统无法完全保证构造边界，必须明确模块可见性与调用边界限制（例如字段私有、构造器仅在 adapter 模块内可见、三证明验证入口只接受该类型而不接受裸 `Fr`），并说明哪些边界是代码强制、哪些依赖调用约定。

**信任边界链路（修订后契约）**

```
User/API Input
    ↓
RootRecord ID
    ↓
Trusted Root Registry
    ↓
C.1 RootRecord Trust Adapter
    ├── Canonical parsing
    ├── Domain/schema validation
    ├── Publisher key lookup
    ├── Ed25519 signature verification
    ├── Epoch/version freshness
    └── Rollback protection
    ↓
VerifiedRootRecord
    ↓
O2RAuthB318ThreeProofVerifier
    ↓
R_auth.PI[12] == trusted_root_commitment
```

三证明验证器仍只负责 proof 验证与字段相等比较，不替代 C.1 的签名与 freshness 验证。`POST /proofs/verify` 的 `ProofVerifyRequest` 只接受 `resource_edge_root_id` 引用，不再接受调用方指定的 `trusted_resource_edge_root_commitment`；proof public input 永远不是可信 root 的来源。C.1 完成后，也不得宣称 Allocation Ledger CAS、Executor 执行真实性或 Journal exactly-once 已得到密码学证明。

### 5.2 C.0-R2 契约一致性修正

本轮仅修改 `web/spec/openapi.yaml`、`web/spec/DATA_MODEL.md` 与本报告。以下是三处修正的统一口径；它们只定义目标 API 契约，不代表 Web MVP 已实现。

#### 5.2.1 ResourceEdgeRoot 的 u64 API 表达

`mapping_version`、`map_epoch`、`ledger_state_version` 在 OpenAPI、DATA_MODEL 与本报告统一为 `type: string`、`pattern: '^(0|[1-9][0-9]*)$'`、`maxLength: 20`。范围为 `0..=18446744073709551615`；只接受规范十进制形式，拒绝负数、前导零（数字 `0` 除外）、小数、科学计数法、非数字字符和溢出。服务端先解析为 `u64`，再进入底层 Fr/u64 规范化、签名消息构造与 RootCommit 重算；API 十进制字符串不是签名消息字节。

源码核对结果（以当前 worktree 实际文件为准）：

- `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:16-18`：签名字节 domain 为 `P2_5_1_RESOURCE_EDGE_ROOT_RECORD_SIGNATURE_V1`，schema 为 `u32 = 1`。
- `src/host.rs:143-154`：`scalar_to_u64` 要求 32 字节小端表示的高 24 字节全为零，再按低 8 字节 `u64::from_le_bytes` 解析；非 u64 输入以 `NonU64Field` 拒绝。
- `src/host.rs:160-185`：签名字节为 `ASCII(domain) || 0x00 || schema_u32_le(4) || fr_le_bytes(32) || fr_le_bytes(32) || u64_le(8) || u64_le(8) || u64_le(8) || fr_le_bytes(32)`。
- `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:49-50`：RootCommit Poseidon 层 domain 为 `P2_5_1_RESOURCE_EDGE_ROOT_COMMIT_V1`，schema 为 `u64 = 1`；与签名字节层常量分离。

未发现源码口径与上述约定冲突；若后续源码变更，以源码为准并先报告差异，不得静默改写契约。

契约级边界向量：

| 输入 | 预期 | 依据 |
| ---- | ---- | ---- |
| `0` | accept | 规范十进制，`0` 是唯一允许的前导零形式 |
| `1` | accept | 规范十进制 |
| `18446744073709551615` | accept | `u64::MAX`，20 位 |
| `18446744073709551616` | reject | 溢出 `u64`，服务端解析失败 |
| `-1` | reject | 负号，不匹配规范十进制 |
| `01` | reject | 非规范前导零 |
| `1.0` | reject | 小数 |
| `1e3` | reject | 科学计数法 |

这些是文档/契约级向量；本轮没有新增实现代码或测试文件。

#### 5.2.2 ProofBundle 生命周期状态机

当前仓库没有 Web 状态实现源码；三个状态枚举只存在于 `openapi.yaml` 与 `DATA_MODEL.md`。核对结果无差异，统一为：

- `ProofStatus`: `PENDING / VALID / INVALID`
- `AnchorStatus`: `PENDING / VALID / INVALID`
- `RootMatchStatus`: `PENDING / MATCHED / UNTRUSTED`

契约不定义任何额外生命周期状态名，三个字段按下列规则推进：

1. 创建 ProofBundle 时，三个状态字段均为 `PENDING`；证明材料可以尚未提交。
2. `proof_status` 离开 `PENDING` 时，三份 proof、三组 public inputs 与 `vk_set_id` 引用必须齐全。
3. `anchor_status` 离开 `PENDING` 时，三证明 anchor 输入及验证结果必须可追溯。
4. `root_status` 离开 `PENDING` 时，必须存在 `resource_edge_root_id`、Registry 记录引用与 Adapter 验证结果。
5. 三个字段各自表达独立验证阶段；一个字段的 `VALID` 不等于整个三证明协议成功。
6. 整体成功复用 `VerificationResult.status` 的 `OverallVerificationStatus`：`ACCEPTED` 仅在 `proof_status=VALID`、`anchor_status=VALID`、`root_status=MATCHED` 同时成立时派生；不新增整体状态枚举。
7. 失败时保留失败阶段与 `failure_code`，后续成功阶段不得覆盖失败状态。

状态组合合理性检查：

| 组合 | 判定 | 说明 |
| ---- | ---- | ---- |
| `PENDING / PENDING / PENDING` | 未完成 | proof/public inputs 可缺；trusted root commitment absent。 |
| `INVALID / PENDING / PENDING` | 失败 | proof 材料齐全；失败阶段保留；整体非成功。 |
| `VALID / INVALID / PENDING` | 失败 | proof 成功不替代 anchor 结果；整体非成功。 |
| `VALID / VALID / UNTRUSTED` | 失败 | root 失败原因保留；trusted root commitment absent；整体非成功。 |
| `VALID / VALID / MATCHED` | 成功 | 三个子状态全部成功；trusted commitment 存在且仅来自 `VerifiedRootRecord`；整体可为 `ACCEPTED`。 |

#### 5.2.3 trusted root commitment 条件必填

| `root_status` | `trusted_resource_edge_root_commitment` | 其他约束 |
| ---- | ---- | ---- |
| `PENDING` | absent | 尚无 Adapter 成功输出。 |
| `UNTRUSTED` | absent | 必须保留失败原因；不得要求已验证可信 commitment。 |
| `MATCHED` | required | 值只能来自 `VerifiedRootRecord`；必须建立在 C.1 Adapter 完整验证成功之上。 |

禁止从 `R_auth.PI[12]` 或调用方提交的 proof public inputs 反向赋值；`ProofVerifyRequest` 继续只接收 `resource_edge_root_id`，不接受任何调用方 trusted root commitment 字段。三层 root 工件（`resource_edge_root_id` 引用、Registry 中的 `ResourceEdgeRoot`、`VerifiedRootRecord` 输出）不得混同。

#### 5.2.4 C.1 约束保持不变

第 5.1 节全部 C.1 约束在 R2 中继续有效且未被削弱：签名 domain/schema 与 Poseidon commitment domain/schema 分离、RootRecord 自带 domain/schema 校验、Publisher key registry 来自可信配置、key rotation/revocation/validity policy、三个 u64 版本字段的 freshness、持久化 rollback protection、`VerifiedRootRecord` 仅由完整验证成功的 Adapter 构造。R2 不宣称 Ledger CAS、Executor、Journal 或跨系统原子性已获得密码学保证，也不进入 C.1 实现。

## 6. 技术限制与诚实边界

- 本阶段没有运行任何 Groth16 setup/prove/verify，也没有虚构测试结果。
- `RAuthB318DualProofVerifier` 与 `O2RAuthB318ThreeProofVerifier` 当前仍不验证 Publisher signature、Registry authenticity、epoch freshness、Ledger CAS 或 rollback protection。
- Journal receipt 只证明签名来源与字段一致，不证明外部工具实际执行；不声称跨库原子性、exactly-once 或全局抗回滚。
- 不声称 soundness、zero-knowledge、anonymity、形式化安全、生产安全或性能优势。
- 本阶段不进入 C.1，不开发 Web MVP。

最终状态：

```text
P2_5_1_C_0_R2 = READY_FOR_INDEPENDENT_REVIEW
```
