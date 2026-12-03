# P2.5.1-C.2-B2-0R1 — Runtime Integration Design Closure

**阶段性质**：只读设计冻结。不实现 CLI、配置加载器、HTTP API 或数据库迁移；不修改 Rust / Python 源码；不修改 `DATA_MODEL.md`、`openapi.yaml` 或任何既有测试；不创建分支 / worktree；不提交、不推送。

**Design reference BASE**：`636c53c9c14f00583524d66cc7f4f1e5ec696d54`（B1.5-R1，父提交 `a78bc35ac832c447b7e6f016930c8f4120404641`）。

**源码证据来源**：`D:\Research\online-agent-budget-lab-p2-5-1-c-2-b1-5-r1-failure-code-contract-completeness`，其 HEAD 精确等于 BASE 且 clean。本文所有行号均指该 worktree 中的文件。

**日期**：2026-12-03。

---

## 0. 本阶段结论摘要

本轮只补 B2-0 独立审查发现的四项设计缺口，核心结论：

1. **结果语义**：Rust Adapter 存在三条互斥结果路径——`Ok(..Valid)`、`Ok(..Invalid)` 都携带 `VerifiedRootRecord`；`Err(AdapterError::Trust(..))` 表示 Root Trust 失败且**结构上没有** `VerifiedRootRecord`。冻结：RootTrust 失败不得伪造成 Invalid Proof，不得携带 `trusted_resource_edge_root_commitment`。
2. **Publisher Registry**：当前 `PublisherKeyRegistry::new()` 用 `HashMap` 收集，重复 Key ID **静默覆盖（后项胜出）**，无错误信号。B2-1 加载器必须在构造前显式拒绝重复 ID 并 fail closed。
3. **可信配置**：四类配置无生产加载接口；SHA-256 manifest 只能检测相对可信 manifest 的变化，**不能自证可信**；必须定义 manifest 的可信根与保护方式。冻结为启动时整体加载、运行期不可变快照，热更新不纳入 B2-1。
4. **Anchor Store**：`observe_time` 与 `commit_identity` 是**两个独立 IMMEDIATE 事务**，中间验签 / freshness 决策不在事务内；不得声称整个 C.1 业务流程原子。跨进程一致性依赖 SQLite 文件锁 + `busy_timeout`，必须由集成测试证明。

---

## 1. 基线与 worktree 核验

| 检查项 | 只读核验结果 |
| --- | --- |
| 主工作区 `D:\Research\online-agent-budget-lab` HEAD | `30f7a338a95b3ff54d945ab199be3ffad7572b14`，分支 `research/r2-4-phase2-2-witness-gated-dispatch` |
| 主工作区是否等于 BASE | 否；按任务包未切换、未重置、未清理其 3 个无关未跟踪目录 |
| B1.5-R1 worktree HEAD / 父提交 | `636c53c…` / `a78bc35…`，与 BASE 完全一致 |
| B1.5-R1 worktree 状态 | clean，tracking 指向 `origin/p2-5-1-c-2-b1-5-r1-failure-code-contract-completeness` |
| B1.5 worktree HEAD / 状态 | `a78bc35…`，clean |
| 远端 B1.5 / B1.5-R1 | `a78bc35…` / `636c53c…`，均未变 |

停止条件未触发。本阶段只在 B1.5-R1 worktree 新增本文，未修改任何现有文件。

---

## 2. HTTP VerificationResult 结果语义冻结

### 2.1 源码事实：三层结果路径

**第一层 — C.1 `ThreeProofRootAdapter::verify_three_proof_with_root_id()`**
（`experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:222-246`）

```
root_directory.get(root_id)?            → 失败经 From<TrustError> 变为 RootTrust
identity_directory.get(root_id)?        → 同上
trust_adapter.verify_root_record(..)?   → 同上（全链成功后才产生 VerifiedRootRecord）
verifier.verify_three_proof(trusted_bundle) → 得到 proof_result: Result<(), ThreeProofVerificationError>
返回 Ok(RootBoundProofVerification { verified_root, proof_result })
```

关键：`proof_result = Err(..)` 时整体仍是 `Ok(...)`，且 `verified_root` **已存在**；RootTrust 失败则在 `verify_root_record` 的 `?` 处直接 `return Err(RootTrust)`，proof 验证**根本没有执行**。

**第二层 — Adapter `TrustedRuntime::verify()`**
（`experiments/p2_5_1_web_proof_adapter/src/lib.rs:147-183`）

| 输入 | 输出 |
| --- | --- |
| `Ok(outcome)` 且 `proof_result=Ok(())` | `Ok(RuntimeVerificationResult { verified_root, proof: Valid })` |
| `Ok(outcome)` 且 `proof_result=Err(e)` | `Ok(RuntimeVerificationResult { verified_root, proof: Invalid(e) })` |
| `Err(ThreeProofAdapterError::RootTrust(e))` | `Err(AdapterError::Trust(e))` |
| `Err(ThreeProofAdapterError::ProofVerification(e))` | `Err(AdapterError::ProofVerification(e))` |
| wire 解析失败 / 未知 VK 集 | `Err(AdapterError::Wire(..))` / `Err(AdapterError::UnknownVkSet(..))` |

**第三层 — 结果类型定义**
- `ProofVerification::{Valid, Invalid(ThreeProofVerificationError)}`（`lib.rs:87-100`），`failure_code()` 仅 `Invalid` 返回 `Some`。
- `RuntimeVerificationResult { verified_root: VerifiedRootRecord, proof: ProofVerification }`（`lib.rs:102-112`）。
- `VerifiedRootRecord::new` 是**私有构造**（`verifier_adapter.rs:42-52`），只在 `verify_root_record` 全链成功末尾被调用（`verifier_adapter.rs:160-164`）；`trusted_root_commitment()` 是只读投影（`:92-94`）。任何失败路径都无法构造该对象。

### 2.2 三类结果精确定义（冻结）

- **A. 正常证明验证结果**：`Ok(RuntimeVerificationResult)`。
  - `Valid`：`proof = Valid`，`verified_root` 存在。
  - `Invalid`：`proof = Invalid(e)`，`verified_root` 仍存在（root trust 已成功），`failure_code = ProofVerification(e)`。
- **B. Root Trust 失败**：`Err(AdapterError::Trust(TrustError))`（`errors.rs:51-58`、`lib.rs:125-127`）。**没有** `RuntimeVerificationResult`，**没有** `VerifiedRootRecord`，不得伪造可信 root commitment。
- **C. Runtime / Adapter 错误**：`Wire(..)`、`UnknownVkSet(..)`、`AdapterError::ProofVerification(..)`、`DuplicateVkSet(..)`，以及 CLI 进程崩溃 / 超时 /  stdout 无效输出（后三者尚无 Rust 表达，属 B2-1/B2-2 新增）。

**硬边界**：`ProofVerification::Invalid`（`Ok` 内的正常结果）与 `AdapterError::ProofVerification`（`Err` 错误路径）不得混为同一类。前者是"验证计算完成且结论为不通过"，后者是"适配层错误路径"。对外映射可都归入 proof 失败族，但**服务端审计 / 日志必须保留区分**。

### 2.3 HTTP 响应方案冻结（含 200 与 422 的裁决）

**裁决：验证结论（Valid / Invalid / RootTrust 失败）统一使用 HTTP 200 + `VerificationResult`，`status` 取 `ACCEPTED` / `REJECTED`；422 保留给"请求语义不成立、无法进入验证计算"。** 理由：三条结果路径都是"runtime 成功完成一次计算并给出结论"，`VerificationResult.status` 的 `PENDING/ACCEPTED/REJECTED` 状态机（`openapi.yaml:871-877`）与 `ProofBundle` 三状态字段（`:771-792`）本来就是为在成功响应体内表达结论而设计；把正常的数学验证失败当作传输层错误会丢失结构化结论，且无法表达"root 已验证但 proof 不通过"。

| 结果类别 | 内部路径 | HTTP | 响应体 | 客户端可见 code |
| --- | --- | --- | --- | --- |
| 验证通过 | `Ok(..Valid)` | 200 | `VerificationResult(status=ACCEPTED)` | — |
| Invalid Proof | `Ok(..Invalid)` | 200 | `VerificationResult(status=REJECTED)` | `PROOF_INVALID` |
| RootTrust 失败 | `Err(Trust)` | 200 | `VerificationResult(status=REJECTED)` | `ROOT_UNTRUSTED` |
| Wire / malformed | `Err(Wire)` | 400 | `Error` | `MALFORMED_REQUEST` |
| Unknown VK Set | `Err(UnknownVkSet)` | 422 | `Error` | `UNKNOWN_VK_SET` |
| Duplicate VK Set | `Err(DuplicateVkSet)` | 500（理想启动期 fail closed） | `Error` | `SERVER_CONFIGURATION_ERROR` |
| 子进程崩溃 / 不可用 | — | 500 | `Error` | `PROOF_RUNTIME_FAILURE` |
| 子进程超时 | — | 504 | `Error` | `PROOF_RUNTIME_TIMEOUT` |
| stdout 无效输出 | — | 500 | `Error` | `PROOF_RUNTIME_FAILURE` |
| 认证失败 | — | 401 | `Error`（沿用） | `UNAUTHORIZED` |

**与现有契约的关系**：`/proofs/verify` 当前只声明 200/400/401/422（`openapi.yaml:274-282`）；`components.responses` 定义了 `InternalError`（`:412-447`），但 `/proofs/verify` 未声明 500/503/504。因此 500/504 属**契约变更候选 C2**，B2-2 必须补响应声明，不得静默使用未声明状态码。422 的现有 description 是 "Proof or anchor verification failed"（`:438`），与本文"422 仅用于请求语义不成立"存在张力，列为**候选 C3**。本阶段不改契约。

### 2.4 七个必答问题

1. **HTTP 200 与 422 的选择**：见 2.3。验证结论走 200；422 仅用于 `UnknownVkSet` 这类"请求可解析但业务前置条件不成立"。
2. **RootTrust 失败时 VerificationResult 必填字段**：`status=REJECTED`；`checks.trusted_root_matched=false`；**不得**填 `trusted_resource_edge_root_commitment`（`TrustedRootCondition` 已机器校验：UNTRUSTED 禁止该属性，`:814-830`）；`failure_code` 因 UNTRUSTED 而必填（`FailureCodeCondition`，`:831-855`），对客户端只给外部 code。
3. **验证失败时是否仍生成 ProofBundle**：可以且建议生成，用 `root_status=UNTRUSTED` + `proof_status=PENDING` + `anchor_status=PENDING` 表达。**关键**：源码中 root trust 在 proof 验证之前（`verifier_adapter.rs:227-240`），RootTrust 失败时 proof 从未运行，因此 `proof_status` 绝不能写成 `INVALID` 或 `VALID`；这正是不把 RootTrust 失败伪装成 Invalid Proof 的落地方式。
4. **允许为空的字段**：仅 `trusted_resource_edge_root_commitment` 在 `root_status != MATCHED` 时 absent；`failure_code` 在非失败状态可 null；`VerificationResult.checks` 各布尔字段**不可为空**（见候选 C1）。
5. **失败响应不伪造已验证 root**：RootTrust 失败路径无 `VerifiedRootRecord`；外部响应不得出现可信 commitment、不得出现 `root_status=MATCHED`、不得出现 `checks.trusted_root_matched=true`；禁止从 R_auth.PI[12] 或 proof public input 回填。
6. **内部 `failure_code` 是否原样返回客户端**：**否**。内部 `Wire(..)/RootTrust(..)/ProofVerification(..)/UnknownVkSet(..)/DuplicateVkSet(..)` 字符串含 `{error:?}` 调试内容（`errors.rs:88-98`、`lib.rs:114-123`），只写服务端审计日志；客户端只收稳定外部 code + `request_id`。
7. **`request_id` 与日志关联**：Gateway 沿用现有 `request_id` 生成 / 透传逻辑（`web/server.py:132-139`）与审计事件记录；`request_id` 作为 CLI 调用的关联元数据传入 worker 并写入 worker stderr / 结构化日志（不进入 `ProofVerifyWireRequest`，保持 `deny_unknown_fields`），使 Gateway 审计、worker 日志、外部响应三者可用同一 `request_id` 关联。

### 2.5 契约变更候选（B2-2 前必须裁决，本阶段不改 schema）

- **C1 — `VerificationResult` 必填字段数据源缺口**：`VerificationResult` 必填 `proof_id`、`status`、`checks`（`openapi.yaml:856-869`）；`checks` 含 8 个必填布尔（`:878-888`）。其中 `allocation_cas_committed`、`executor_authorized`、`journal_intent_recorded`、`journal_result_recorded` 属 B2 范围外能力；`proof_valid` 与 `cross_proof_anchors_valid` 无法从 Adapter 单一 `proof_result` 拆分；`proof_id` 依赖 ProofBundle 持久化，而 `web/store.py` 当前无 proof 结果表。B2-2 必须选择：新增精简 outcome schema，或补齐 ProofBundle 持久化与各 checks 的真实数据源。**在此之前不得声称可诚实产出 200 响应体。**
- **C2**：`/proofs/verify` 补声明 500 / 504（及适用的 503）。
- **C3**：统一 422 description 与本文 200/422 裁决。

---

## 3. PublisherKeyRegistry 配置要求

### 3.1 当前实际行为（证据）

`experiments/p2_5_1_c1_resource_edge_root_trust/src/publisher_registry.rs:123-133`：

```
pub fn new(keys: Vec<PublisherKeyRecord>) -> Self {
    let keys = keys.into_iter()
        .map(|key| (key.id().clone(), key))
        .collect::<HashMap<_, _>>();   // 重复 Key ID 静默覆盖，后项胜出
    Self { available: true, keys }
}
```

`PublisherKeyId::new` 仅校验非空与长度 ≤128（`:13-20`）；`PublisherKeyRecord::new` 仅校验 `valid_from < valid_until`（`:51-72`）；`lookup` 检查 `available`、状态与半开有效期 `[valid_from, valid_until)`（`:98-149`）。**没有任何重复 ID 检测。**

### 3.2 为什么不能直接把未校验输入交给 HashMap 收集

`HashMap::collect` 对重复 key 的行为是后写覆盖前写且**不报错**：最终哪个 Ed25519 公钥被视为可信，由配置中记录的**排列顺序**隐式决定。若配置源（文件 / 清单生成流程）被影响，攻击者可追加一个同 ID 的条目来替换可信公钥，而系统不会给出任何失败信号。这会直接破坏"公钥只来自服务端可信配置"的前提。因此"能构造出 registry"不等于"registry 可信"。

### 3.3 B2-1 加载器必须执行的检查

1. 解析配置后、构造 `PublisherKeyRegistry` **之前**，先收集全部 `PublisherKeyId`，显式检测重复；发现重复即返回初始化错误，不构造 registry。
2. 对每条记录执行 `PublisherKeyId::new` / `PublisherKeyRecord::new` 的全部校验，任一失败即 fail closed。
3. 校验 `status`、`valid_from`、`valid_until` 与清单版本的一致性；吊销 / 过期记录按现有 `lookup` 语义处理，不在加载期静默丢弃。
4. 加载器只接受服务端固定路径；不得由请求或请求派生的路径决定。
5. 重复 ID 的初始化失败语义：与 `TrustedVkRegistry::new` 的 `DuplicateVkSet`（`lib.rs:59-68`）对齐——**启动失败、worker 不进入服务状态**；不得降级为"取第一条"或"取最后一条"。

### 3.4 冻结的测试要求

- 重复 Publisher Key ID → 加载器 fail closed；断言不产生可用 registry。
- 两条记录仅 Key ID 相同、公钥不同 → 断言没有被静默覆盖（无任何公钥可用于该 ID）。
- 与已有 `validity_boundary_*` / `invalid_validity_window_is_rejected` 测试（`publisher_registry.rs:169-196`）一起回归。
- 本阶段**不修改** `PublisherKeyRegistry` 实现；上述重复检测是 B2-1 加载器职责（若将来要下沉到 `new()`，须单独变更并审查，不得在本阶段顺手改）。

---

## 4. 服务端可信配置完整性与生命周期

### 4.1 来源与权限

- 五类配置均来自**服务端固定路径**，路径由可信代码常量或启动参数给出，不得来自请求体、查询参数、header 或任何客户端可控输入。
- Windows 11 部署：配置目录与文件 ACL 仅允许部署 / 服务账户写入，Gateway 运行账户只读；Anchor Store DB 所在目录对 worker 账户授予最小读写权限；拒绝继承的宽松 ACL。
- **测试密钥与服务端可信密钥严格隔离**：测试 fixture 使用固定 seed 的 Groth16 setup、`SigningKey::from_bytes(&[0x11;32])` 与 `temp_db_path()`（`tests/common/mod.rs`），这些是测试数据，**不得**出现在服务端配置目录，也不得作为"已部署生产配置"的证据。
- 研究实验配置与生产可信配置分开存放，不得共目录。

### 4.2 完整性与一致性

- 每份配置文件（VK bytes、RootRecord 清单、IdentityBinding 清单、Publisher Key 清单、manifest）计算 SHA-256，与可信 manifest 比对。
- **SHA-256 manifest 不能自证可信**：若 manifest 与配置文件位于同一可写目录，哈希只能检测意外损坏，无法防御"同时替换文件与 manifest"的有意篡改。manifest 的可信根必须来自受保护来源，例如：构建期注入的公钥签名、受控发布管道写入的只读挂载、或硬件 / 平台根信任。B2-1 必须明确选定其一并说明保护方式；"清单里有哈希"本身不提供可信性。
- VK Set 与 `vk_set_id` 绑定：清单固定 `vk_set_id → 三份 VK 字节` 映射，加载后由 `TrustedVkRegistry::new` 检测重复 ID（`lib.rs:59-68`）；调用方只能引用 ID，不能提交 VK material（`wire.rs` `deny_unknown_fields`）。
- RootRecord / IdentityBinding / Publisher Key 版本一致性：manifest 记录各清单版本；跨版本不一致即加载失败。`resource_scope_id` 绑定与 root id → scope 映射按 C.1 既有语义（`verifier_adapter.rs:145-149`、`anchor_store.rs:193-221`）。
- 重复 ID / 冲突记录拒绝：VK 重复见上；Publisher Key 重复见第 3 节；RootRecord / Binding 同 ID 冲突一律加载失败，不得静默取一。
- 加载失败 fail closed：任何校验失败 → worker 不进入服务状态 → 请求返回 `SERVER_CONFIGURATION_ERROR`（或启动期直接失败）。

### 4.3 生命周期

- **冻结：启动时整体加载 + 校验，运行期不可变配置快照。** 热更新不纳入 B2-1。
- 更新配置通过重启 worker 完成，避免部分配置生效（新 VK + 旧 registry、新 RootRecord + 旧 Publisher Key 等混合状态）。
- 旧版本请求处理：worker 重启后只认当前快照的 `vk_set_id` / `resource_edge_root_id`；旧 ID 不在快照中即返回 `UnknownVkSet` 或 RootTrust 失败，不回退到旧配置。
- Anchor Store 与静态配置版本协调：manifest 记录 anchor DB 的 schema / 配置版本标识；版本不匹配即加载失败，防止不同配置版本意外共用同一 Anchor Store（对应第 5 节测试 6）。
- 不声称生产级 VK Set / Publisher Registry / RootRecord 已部署；本阶段只冻结加载要求。

### 4.4 配置矩阵（设计要求，非现状声明）

| 配置 | 当前实际来源（BASE） | 生产加载接口 | B2-1 要求 | 状态 |
| --- | --- | --- | --- | --- |
| O2/R_auth/B318 VK Set | 测试 fixture 固定 seed setup；`PinnedVkSet::new` 只接收已反序列化对象（`lib.rs:37-51`） | 无 | 固定路径加载 canonical VK bytes + manifest 哈希 + ID 绑定 | BLOCKED |
| RootRecord Directory | fixture `signed_record()` + `insert()` 内存构造 | 无（`new()`/`insert()` 内存 HashMap） | 固定清单加载 + 验签入口复用 `from_input` | BLOCKED |
| Root Identity Binding Directory | fixture `signed_binding()` + `insert()` | 无 | 同上，与 RootRecord 版本一致 | BLOCKED |
| Publisher Key Registry | fixture `SigningKey::from_bytes(&[0x11;32])` | 无 | 固定清单加载 + 第 3 节重复 ID 拒绝 | BLOCKED |
| Anchor Store | `SqliteAnchorStore::open(path)`（`anchor_store.rs:77-109`） | 部分：`open(path)` 存在 | 固定 DB 路径 + 版本标识 + 并发策略 | PARTIAL |

---

## 5. Anchor Store 跨进程约束

### 5.1 事务边界源码事实（`experiments/p2_5_1_c1_resource_edge_root_trust/src/anchor_store.rs`）

- `SqliteAnchorStore { connection: Mutex<Connection> }`（`:72-74`）：`Mutex` 只保证**单进程内**串行。
- `open()`：`busy_timeout(5000ms)`（`:79-81`），建三张表（`:85-103`），`reject_legacy_anchor_rows` 拒绝 legacy 行（`:275-299`）。
- `observe_time()`：独立 `TransactionBehavior::Immediate`（`:132-160`），读 high-water mark → `< current` 返回 `ClockRollback` → `> current` 用带旧值条件的 UPDATE，受影响行数 != 1 返回 `ConcurrentAnchorUpdate` → `commit()`。
- `commit_identity()`：另一个独立 `TransactionBehavior::Immediate`（`:177-272`），在**同一事务内**完成 RootId→scope 绑定 + freshness 决策与 anchor 更新（`guarded_update` 用旧值条件，`:301-330`），受影响行数 != 1 返回 `ConcurrentAnchorUpdate`。
- `verify_root_record()`（`verifier_adapter.rs:130-165`）的执行顺序：`(clock)()` → `observe_time`（事务 1 已提交）→ 域 / schema 检查 → registry lookup → 双签名验证 → root commitment 重算 → `commit_identity`（事务 2）→ 构造 `VerifiedRootRecord`。

### 5.2 锁语义与崩溃恢复

- `BEGIN IMMEDIATE`（`TransactionBehavior::Immediate`）在事务开始即取写锁，避免"先读后写"的锁升级死锁；多 worker 进程共享同一 DB 时由 SQLite 文件锁 + `busy_timeout` 协调，写冲突在 5 秒内等待，超时返回 `AnchorStoreUnavailable` / `ConcurrentAnchorUpdate`。
- 进程在事务中途异常退出：未 COMMIT 的事务由 SQLite journal/WAL 恢复机制回滚，已 COMMIT 的变更持久。
- **原子性声明边界**：`commit_identity` 内 identity + anchor 共享一个 IMMEDIATE 事务（文件头 `:4-7` 的描述仅指此处）；但 `observe_time` 与 `commit_identity` 是**两个独立事务**，中间的验签 / freshness 决策不在任何 SQLite 事务内。因此**不得声称整个 C.1 业务流程原子**。可声称的仅是：high-water mark 更新原子、identity+anchor 提交原子、跨进程写冲突 detection、SQLite 级崩溃恢复。

### 5.3 冻结的跨进程测试（B2-1 必须实现）

1. 两个独立 worker 进程并发提交不同 RootRecord → 两者结果可预期（成功或明确 `ConcurrentAnchorUpdate`），DB 最终状态一致，无半绑定。
2. 两个 worker 并发推进 trusted-clock high-water mark → 单调递增，任何进程内都不回退；复用并扩展现有 `concurrent_clock_observation_never_moves_backwards`（`:453-470`，当前是同进程两线程，需升级为两进程）。
3. busy / locked 时返回明确 Runtime / Store error（`AnchorStoreUnavailable` / `ConcurrentAnchorUpdate`），不得超时静默成功。
4. worker 在 `commit_identity` 事务中途异常退出，重启后 DB 一致：无半写的 identity / anchor，high-water mark 已提交值可解释。
5. 连续跨进程请求不能绕过 rollback / freshness：任意进程提交的过期 `map_epoch` / `mapping_version` / `ledger_state_version` 都被 `StaleMapEpoch` / `MappingVersionRollback` / `LedgerStateVersionRollback` / `SameVersionContentConflict` 拒绝（`lib.rs:48-51`）。
6. 不同配置版本不得意外共用 Anchor Store：manifest 版本标识不匹配的 worker 加载失败，不读写同一 DB。

现有单进程测试 `clock_high_water_mark_advances_and_rejects_rollback`（`:423-433`）、`survives_reopen`（`:435-451`）作为底层基线保留；它们不足以证明跨进程性质。

---

## 6. B2-1 / B2-2 实现边界

### B2-1 — Trusted Runtime Configuration + Rust CLI（仅设计，本阶段不实现）

- 实现配置 manifest 与 SHA-256 校验，明确 manifest 可信根与保护方式（第 4.2 节）。
- 服务端固定路径加载 VK / RootRecord / IdentityBinding / PublisherKey；Publisher 重复 ID 拒绝（第 3 节）；VK 重复 ID 沿用现有 `DuplicateVkSet`。
- Anchor Store 固定 DB 路径 + 版本标识；跨进程并发策略与第 5 节测试。
- 给 crate 增加 `[[bin]]`：stdin 读 `ProofVerifyWireRequest` JSON → `TrustedRuntime::verify()` → stdout 输出结构化结果；退出码语义（配置失败非零、验证结论零）与 stderr 处理（不回显内部错误给客户端）；`request_id` 作为关联元数据进入日志。
- 不实现 HTTP；不修改冻结的三证明 verifier / C.1 / 电路。

### B2-2 — Python Gateway HTTP Integration（仅设计，本阶段不实现）

- `POST /proofs/verify` 替换 501；subprocess 调用 CLI + timeout；HTTP 状态与错误映射（2.3 节）；`request_id` / 审计；内部错误不外泄；Gateway→CLI 端到端测试（含崩溃、超时、并发、注入禁止字段）。
- 裁决 C1/C2/C3 后再确定 200 响应体；在此之前不得声称 HTTP API 已实现。

**明确**：B2-1 交付后仍不代表 HTTP API 已实现；B2-2 交付前 `/proofs/verify` 仍是 501（`web/server.py:468-469, 488-489`）。

---

## 7. 安全性质与声明边界（当前尚不能声称已实现）

- 生产可信配置来源与 manifest 可信根（四类 BLOCKED、一类 PARTIAL）。
- Publisher 重复 ID 拒绝（当前 `HashMap` 静默覆盖）。
- Rust CLI 进程边界、`[[bin]]`、退出码 / stderr 协议（当前 crate 只有 `[lib]`，无 `fn main`）。
- HTTP 错误映射、`/proofs/verify`（当前 501）。
- 跨进程 freshness / rollback、配置版本隔离（当前仅同进程两线程测试）。
- 200 响应体的诚实填充（C1 数据源缺口）。
- 生产级密钥轮换、多租户身份认证。
- 不声称 CI 通过（无 workflow run）、不声称形式化安全 / ZK / 匿名性 / 原子性 / exactly-once / 性能优势。
- 不声称主工作区处于 BASE（实际 `30f7a33`）。

---

## 8. 未解决问题汇总

1. **C1**：`VerificationResult.proof_id` 与 8 个 `checks` 的数据源；proof/anchor 状态拆分（Adapter 只给单一 `proof_result`）。
2. **C2**：`/proofs/verify` 声明 500 / 504（及适用 503）。
3. **C3**：422 description 与 200/422 裁决统一。
4. manifest 可信根的具体选型与部署保护。
5. Anchor Store 并发上限、timeout 值、每请求新进程 vs 进程池。
6. ProofBundle / 验证结果是否持久化及表结构（当前 `web/store.py` 无此表）。
7. 配置更新策略（本阶段冻结为运行期不可变，重启更新）。

以上均留待 B2-1 / B2-2 独立任务包裁决，本阶段不擅自处理。

---

## 9. 证据文件清单（全部只读，HEAD=BASE）

- `experiments/p2_5_1_web_proof_adapter/src/lib.rs`
- `experiments/p2_5_1_web_proof_adapter/src/errors.rs`
- `experiments/p2_5_1_web_proof_adapter/src/wire.rs`
- `experiments/p2_5_1_web_proof_adapter/tests/common/mod.rs`
- `experiments/p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs`
- `experiments/p2_5_1_c1_resource_edge_root_trust/src/publisher_registry.rs`
- `experiments/p2_5_1_c1_resource_edge_root_trust/src/anchor_store.rs`
- `experiments/p2_5_1_c1_resource_edge_root_trust/src/lib.rs`（TrustError）
- `web/server.py`、`web/errors.py`、`web/store.py`
- `web/spec/DATA_MODEL.md`、`web/spec/openapi.yaml`

**声明**：本阶段只新增本文；未修改任何 Rust / Python 源码、未修改 `DATA_MODEL.md` / `openapi.yaml`、未修改任何既有测试、未运行构建或测试、未创建分支 / worktree、未提交、未推送。
