# I1.3-C-004-003-D3 — Bounded Protocol Decisions

> 协议决策收敛阶段的独立决策记录。本文件**只做有边界的协议决策**，不实现任何功能，
> 不修改冻结契约、电路、Public Inputs 或 VK。所有结论按证据强度分级标注：
> `VERIFIED`（本次独立复核的源码/冻结契约直接支持）、`REPORTED`（此前任务报告或任务包
> 给定事实，尚未独立复核）、`PROPOSED`（本次提出的协议方案）、`UNRESOLVED`（缺少证据
> 或决策）。**PROPOSED 不得被读作 VERIFIED。**

---

## 0. 任务范围与固定基线

| 项 | 固定值 |
|---|---|
| 任务 | I1.3-C-004-003-D3 — Bounded Protocol Decisions |
| Parent SHA | `dd1cf4c89b0f6ab5216c79bb2bd440e4704210b6` |
| 新 worktree | `D:/Research/online-agent-budget-lab-i1-3-c-impl-004-003-d3` |
| 新分支 | `i1-3-c-impl-004-003-d3-bounded-protocol-decisions` |
| 原审计 worktree（只读保留） | `D:/Research/online-agent-budget-lab-i1-3-c-impl-004-003-state-p0-audit` @ `dd1cf4c` / `i1-3-c-impl-004-003-state-p0-audit` |
| Publish Root | `D:/Research/_publish/online-agent-budget-lab` @ `84fbb342910015acfdc2d293c4f6b5e37a3995a2` |
| 授权变更 | 仅新增本文件 `docs/research/I1-3-C-004-003-D3-bounded-protocol-decisions.md` |

最终状态：**`PARTIALLY_DECIDED_WITH_EXPLICIT_BLOCKERS`**。

理由：四项阻塞的**决策方向均已收敛到可独立审查程度**（权威来源、职责边界、失败语义、
当前性协议、幂等一致性均有明确方案），但 `DST_RESOURCE` 名称（O9）、Snapshot 签发主体与
信任根（O3）、Trusted Call Context Provider（O10）、Binding Key Registry 发布/信任根
（AUTH-C2-REG）四类关键信息仍缺冻结证据。按任务 §0「不得为了达到 READY 而强行填补
证据缺口」与 §10「如果 Registry/信任根仍未确定，明确标为阻塞项」，不宣布
`DECISIONS_READY_FOR_INDEPENDENT_REVIEW`。

---

## 1. Phase 0 只读门禁记录

| CHECKED | EXPECTED | OBSERVED | PASS / FAIL |
|---|---|---|---|
| Repository identity | `kaikai-cao/online-agent-budget-lab` | Publish Root `origin = https://github.com/kaikai-cao/online-agent-budget-lab.git` | PASS |
| Parent 对象类型 | `commit` @ `dd1cf4c…` | 发布仓 `cat-file -t = commit`，`rev-parse --verify ^{commit} = dd1cf4c…`；审计 worktree 同 | PASS（见下方说明） |
| 原始研究仓 HEAD/分支/状态 | 仅核验记录 | HEAD `30f7a33…` / 分支 `research/r2-4-phase2-2-witness-gated-dispatch` / 3 个 untracked `experiments/` 目录 | OBSERVED（只读，未触碰） |
| 审计 worktree HEAD/clean | `dd1cf4c…` / clean | HEAD `dd1cf4c…`、分支 `i1-3-c-impl-004-003-state-p0-audit`、`status --short` 空 | PASS |
| 新 worktree 路径 | 不存在 | `NOT_EXISTS` | PASS |
| 新分支 | 不存在 | `branch --list` 空 | PASS |
| Publish Root HEAD/clean | `84fbb34…` / clean | HEAD `84fbb34…`、`status --short` 空 | PASS |
| 历史 worktree 数与锁定态 | 记录，不改动 | 发布仓 110 个 worktree；`b2-2-1-r1`、`c-1-r1-root-identity-clock` 为 locked；审计 worktree 无 locked | OBSERVED（未触碰） |

**Parent 对象可见性说明（重要）**：原始研究仓 `D:/Research/online-agent-budget-lab` 的
`git cat-file -t dd1cf4c…` 返回 `fatal: could not get object info`（该仓对象库不完整，为
GIT-ENV-01 既定事实）；同一对象在完整克隆 Publish Root 与审计 worktree 中均为有效
`commit`。审计 worktree 的 `.git` 指向
`_publish/online-agent-budget-lab/.git/worktrees/…state-p0-audit`，即 D1/D2 与审计链本身
就以 Publish Root 对象库为创建源。故本次沿用相同源创建 D3 worktree，符合阶段一致性，
**不对原始研究仓执行 fetch 或补对象**（GIT-ENV-01 硬约束）。

门禁通过后才创建 D3 worktree。创建后核验：HEAD `dd1cf4c…`、分支
`i1-3-c-impl-004-003-d3-bounded-protocol-decisions`、`status --short` 空（clean），
Publish Root HEAD 仍为 `84fbb34…`。以上均为本次会话实际执行并记录的只读结果。

---

## 2. D2 证据摘要与独立复核

任务包给定 D2 结论为 `PARTIALLY_READY`（`REPORTED`）。本次对其中四项阻塞做源码级独立
复核，结果如下（路径均相对 D3 worktree）：

| 编号 | D2 给定事实（REPORTED） | 本次独立复核（VERIFIED） | 证据 |
|---|---|---|---|
| O9 | C1 Rust 信任基础设施完整；root_commitment 用 Poseidon | 确认。`ResourceEdgeRootRecord` 九字段齐全；`root_commitment = Poseidon(resource_edge_root, allocation_state_commit, mapping_version, map_epoch, ledger_state_version, publisher_commitment)` 六输入；`resource_edge_root` 为 32B little-endian Fr | `experiments/p2_5_1_c1_resource_edge_root_trust/src/record.rs:107-120,170-178,326-337` |
| O9 | C1 未接入 Python Runtime | 确认。无 Python 侧 root bridge；`runtime_commitments.py` 仅有 identifier→Fr 映射，无 Root Record 投影 | `src/online_budget/runtime_commitments.py:1-109` |
| O3 | 有计数器/签名收据，无独立 Snapshot Root | 确认。`budget_meta` 有 `global_used_count`/`next_global_sequence`；`reservations` 三态 `RESERVED/CONSUMED/RELEASED`；`ReservationReceipt` 为签名收据；无 snapshot root/commit/version 字段 | `src/online_budget/coordinator.py:134-135,238,575-612`；`src/online_budget/reservation_receipts.py:20-52` |
| O10 | 有 C1 Scope 结构，Poseidon scope_commit；Python 仅 scope_id | 确认。`Scope{resource_active,resource_ids,blinding}`；`scope_commit_native` 用 Poseidon；Grant v2 无 scope 内容字段，仅 `subject_id/context_digest/allowed_tools` | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:77-95,399-425`；`src/online_budget/grants.py:25-46,245-281` |
| AUTH-C2-REG | codec 存在，无 Registry，无生产调用 | 确认。`RuntimeBindingRecordV1` TLV + Ed25519 sign/verify 齐备；`binding_key_id/key_epoch` 已定义；全仓 `verify_runtime_binding_record` 仅见于 codec 自身，无生产装配点；无 Registry | `src/online_budget/runtime_binding.py:89-136,307-350`；grep 全 `src/` 无生产调用 |

补充冻结契约事实（VERIFIED）：
- 五个承诺与 DST 冻结于 §9.3/§9.4，Fr 序列化 32B 大端、`≥ r` 拒绝（§5.2/§9.5）。
- `call_commit` **不进入** proof public input、**不是**幂等键；唯一幂等键为 `UNIQUE(operation_id)`（§9.6/§13.5）。
- `EXACTLY_ONCE_CLAIM = NOT_CLAIMED`（§13.5.3/§13.5.5）。
- `amount` 强制相等：`RuntimeAllocationAdmission.amount == terminal_requested_cost == allocation_binding_commit.amount`（§13.6）。

---

## 3. D3-A — O9 Resource Root Commitment Projection

### 3.1 A1 权威输入

```
O9_DECISION.authoritative_source =
    VerifiedRootRecord.resource_edge_root()        # PROPOSED，证据强
```

- `resource_edge_root` 是 Root 记录的实质内容锚点（32B canonical LE Fr，C1 已拒绝非规范编码：
  `record.rs:23-36`）。它由 C1 `TrustAdapter::verify_root_record()` 在**全部**信任检查通过后
  才随 `VerifiedRootRecord` 产出（`verifier_adapter.rs:130-171`）。
- **不**采用「Root Record 其他状态字段拼接」作为权威输入：`mapping_version`/`map_epoch`/
  `ledger_state_version`/`publisher_commitment` 是 Freshness 与身份绑定材料，已进入签名消息
  与 `root_commitment` 的 Poseidon 前像（`record.rs:142-150,170-177`），不需要也不应重复进入
  Runtime 承诺前像。
- 该决策不是凭字段名相似：Python 侧必须消费 `VerifiedRootRecord` 能力对象，而不能从
  `CcjFrame.payload`、HTTP body 或任何 proof bundle 自带字段提取 `resource_edge_root`。

### 3.2 A2 信任前置条件与责任边界

| 检查项 | 完成方 | 证据 |
|---|---|---|
| Publisher Registry lookup（`publisher_key_id`） | C1 Rust | `verifier_adapter.rs:146` / `publisher_registry.rs:165-170` |
| Publisher key status（`Active`/`Revoked`） | C1 Rust | `publisher_registry.rs:34-36,99-107` |
| Validity interval `[valid_from, valid_until)` 半开 | C1 Rust | `publisher_registry.rs:98-105` |
| Publisher commitment match | C1 Rust | `verifier_adapter.rs:147-149` |
| Root Identity Binding 签名 + 与 record 一致性 | C1 Rust | `verifier_adapter.rs:151-152` |
| Root Record 签名（canonical message） | C1 Rust | `verifier_adapter.rs:154-155` |
| Root commitment 重算（Poseidon 六输入）与声明值一致 | C1 Rust | `verifier_adapter.rs:157-160` |
| Freshness / anti-rollback（本地单调锚点 `commit_identity`） | C1 Rust | `verifier_adapter.rs:162-164` |
| LE→BE 字节序转换、32B 大端 Fr 规范化、DST 域绑定 | Python Runtime / 可信桥接层（**待实现**） | 契约 §5.2/§9.5 |

结论：**所有 Root 真实性检查必须由 C1 Rust 完成后，Python 只消费已验证能力对象**。
Python 侧不得重做或跳过 C1 检查，也不得接收裸 `resource_edge_root` 值。

### 3.3 A3 Runtime Commitment 前像

```
resource_root_commit = hash_to_field(
    canonical_resource_root_encoding,
    DST_RESOURCE
)
canonical_resource_root_encoding = BE32(resource_edge_root)     # PROPOSED：仅 32B 大端 Fr，唯一输入
```

- 是否含 Root ID / 版本 / 其他元数据：**PROPOSED 不含**。理由：Root 签名覆盖
  `resource_edge_root + allocation_state_commit + mapping_version + map_epoch +
  ledger_state_version + publisher_commitment`；`root_commitment` 重算覆盖同一组；Freshness
  以 `content_fingerprint`（含 id/domain/schema/全字段/签名，`record.rs:339-359`）为抗回滚锚点。
  `resource_edge_root` 的真实性、当前性、抗回滚已由这三层保护，Runtime 承诺只承担「把该
  已验证值映射进契约 §9 AllocationBindingCommit tag 0x02 的 Fr 槽位」的职责。
- 不同 Root Record 版本是否可能映射为同一 Runtime Commitment：**可能**（`UNRESOLVED` 影响）。
  若两个受信 Root 版本携带相同 `resource_edge_root` 而仅元数据不同，本 PROPOSED 编码会产生
  相同 `resource_root_commit`。这对合同 §14.4 的「旧证明拒绝依赖 Host/Root Trust、不依赖
  电路」是可接受的（当前性由 Host 的 `root_version ≥ 防回滚锚点` 与 Freshness 单独保证），
  但必须在实现时显式记录该性质，不得声称 Runtime 承诺本身提供版本唯一性。
- **DST 不得冻结**（`UNRESOLVED`）：契约 §14.3 把 `DST_RESOURCE = "OA-RT-RESOURCE-v1"`
  明确标为「（提议）」+ `NEEDS_FURTHER_EVIDENCE`，且 Python 实际实现
  `runtime_commitments.py:48` 使用的是 `P2_5_1_ID_V1`（SHA-256 域分隔，非 XMD），二者属
  不同体系。任务 §3.2 A3 禁止擅自使用 `OA-RT-RESOURCE-v1`。本决策只冻结**前像结构与
  字节序**，DST 名称与长度留给 Root 发布方与 Runtime 共同冻结（对齐 §14.3 要求）。

### 3.4 A4 三种 Root 对象区分

| 对象 | 定义 | 域/字节序 | 角色 |
|---|---|---|---|
| `resource_edge_root` | Root 记录中的实质内容锚点 | 32B canonical **LE** Fr（C1） | O9 唯一权威输入源 |
| `root_commitment` | `Poseidon(六输入)`，C1 重算比对 | Fr（C1 Poseidon） | C1 Root Trust 完整性校验；**不得改名复用** |
| `resource_root_commit` | 契约 §9 AllocationBindingCommit tag `0x02` | 32B **大端** Fr，`< r` | Runtime Binding 独立承诺槽位 |

禁止把 C1 `root_commitment` 直接改名复用为 `resource_root_commit`：两者算法（Poseidon vs
XMD/hash-to-field）、字节序（LE vs BE）、信任职责（C1 完整性 vs Runtime 绑定）均不同。
若 Runtime 承诺仅承诺 `resource_edge_root`，该值由「Root 记录签名 + root_commitment 重算 +
Freshness 抗回滚」三层保护（见 A2 证据），因此 `resource_root_commit` 无需重复编码这些字段。

### 3.5 A5 最小 Rust → Python 桥接接口（PROPOSED，本任务不实现）

| 项 | 方案 |
|---|---|
| 输入类型 | `resource_edge_root_id`（`RootId` 字符串）；调用方**只提供 id**，不提供 commitment/时间/key（对齐 `verifier_adapter.rs:204-205`） |
| 输出类型 | `VerifiedRootRecord` 能力对象；Python 读取其 `resource_edge_root()` → 32B 大端 Fr bytes |
| 验证责任 | 全部在 Rust C1 `TrustAdapter`（A2 表逐项）；Python 只在收到能力对象后做 LE→BE 与 DST 绑定 |
| 失败语义 | C1 任一 `TrustError` → fail closed；Python 无 `VerifiedRootRecord` 则不计算 `resource_root_commit`，不得降级为默认值 |
| 字节序转换 | `CanonicalFr::to_canonical_le_bytes()` → 显式反转为大端 → 校验 `< r` → 32B 大端输出 |
| 固定向量 | 必需：Rust LE ↔ Python BE 双向；canonical Fr `< r` 边界；DST/XMD 已知答案向量（当前 `VECTOR_STATUS = NOT_YET_COMPUTED`，契约 §5.4） |

```
O9_DECISION:
  authoritative_source: VerifiedRootRecord.resource_edge_root()（PROPOSED；C1 全验证后能力对象）
  validation_boundary: 全部 Root 真实性检查由 C1 Rust 完成；Python 仅做 LE→BE、DST 绑定与能力对象消费
  canonical_preimage: BE32(resource_edge_root)，单输入，不含 Root ID/版本/元数据（PROPOSED）
  DST: UNRESOLVED — 不得冻结 OA-RT-RESOURCE-v1（契约标"提议"+NEEDS_FURTHER_EVIDENCE；
       Python 实际域为 P2_5_1_ID_V1）。名称与长度待 Root 发布方 + Runtime 共同冻结
  byte_order: C1 32B little-endian → Runtime 32B big-endian Fr，< r 校验（VERIFIED 契约 §5.2/§9.5）
  Rust_Python_boundary: 输入仅 RootId；输出 VerifiedRootRecord 能力对象；失败 fail closed；不实现桥接
  fixed_vectors_required: 是 — LE↔BE 双向、Fr 边界、XMD/DST 已知答案向量
  remaining_blockers: DST 冻结；Python root bridge 实现；跨语言固定向量计算
```

---

## 4. D3-B — O3 Allocation State Snapshot Protocol（核心决策）

### 4.1 B1 Snapshot 数据模型（PROPOSED）

设计最小可认证 Snapshot。逐字段说明来源/产生/更新/验证/歧义风险：

| 字段 | 需要 | 可信产生者 | 更新 | 验证 | 歧义/遗漏风险 |
|---|---|---|---|---|---|
| `snapshot_schema_version` | 是 | Coordinator 签发器 | 编码规则变更才升版 | 解码器白名单校验 | 缺则无法域分隔；必须随 DST/布局升级 |
| `snapshot_version` | 是 | Coordinator 签发器 | **每次** snapshot 发布单调 +1 | Runtime 本地单调锚点比较 | **≠ `global_sequence`**：后者是预算分配序号，非状态版本 |
| `config_snapshot_id` | 是（作为绑定字段） | 配置发布链 | 配置变更时变 | 与 Grant/intent 的 `config_snapshot_id` 相等检查 | **≠ 状态版本**：仅标识配置集合，不随每次消费变化 |
| `global_used_count` | 是 | Coordinator `budget_meta` | commit 时 +1 | 对账/签名覆盖 | 计数本身不含 RESERVED 占用 |
| `global_reserved_amount` | 是 | Coordinator 汇总 `RESERVED` reservation | reserve +，commit/release − | 签名覆盖 | 必须与 capacity 检查口径一致 |
| `lease_used_count` | 是 | Coordinator `leases.used_count` | commit 时 +1 | 签名覆盖 | 按 lease 维度对账 |
| `lease_reserved_amount` | 是 | Coordinator 按 lease 汇总 RESERVED | 同上 | 签名覆盖 | 同上 |
| `scope_allocated` | 是 | Coordinator `allocation_scopes.allocated` | commit 时 +amount | 签名覆盖 | 已消费口径 |
| `scope_reserved_amount` | 是 | Coordinator 按 scope 汇总 RESERVED `amount` | reserve +，commit/release − | 签名覆盖 | 源码 `coordinator.py:783-788` 口径 |
| `next_global_sequence` | 是（诊断/绑定） | Coordinator `budget_meta` | 每次分配 +1 | 签名覆盖 | 不是 snapshot_version；不可单独作新鲜度 |
| `scope_id` | 是 | 受信 Grant/配置 | 不随消费变 | 与请求 scope 精确匹配 | 多义或无匹配则拒绝 |
| `issued_at` | 是 | Coordinator 签发器 | 每次签发 | `now >= issued_at` | 仅配合 expiry 使用 |
| `expires_at` | 是 | Coordinator 签发器 | 每次签发 | `now < expires_at` | 只排除过期，不证明当前 |

实现标记：`IMPLEMENTATION_REQUIRED`。不得把「计数器拼接」直接称为已认证 Snapshot；
必须经 B3 canonical encoding + B4 签名 + B5 当前性协议后才具备认证语义。

### 4.2 B2 Reservation 状态语义（VERIFIED，与现有 Coordinator 一致）

| 状态 | 预留占用 | 已消费占用 | 源码证据 |
|---|---|---|---|
| `RESERVED` | 增加 | 不增加 | `coordinator.py:575-584,1068-1089`（capacity 检查含 RESERVED 汇总） |
| `CONSUMED` | 减少 | 增加 | `coordinator.py:1133,1240-1241,1296-1297`（RESERVED→CONSUMED，`allocated + amount`） |
| `RELEASED` | 减少 | 不增加 | `coordinator.py:1324,1352-1353`（RESERVED→RELEASED，无 TTL/自动释放） |

- **reserve 成功**：新增/幂等命中 `RESERVED` → `global_reserved_amount` 与 `lease/scope_reserved_amount` 增加；不增加已消费。保留现有 RESERVED 容量检查语义（`global_used + reserved_global < quota`，`coordinator.py:584,1076`）。
- **commit 成功**：`RESERVED → CONSUMED` → 预留占用减少、已消费增加（`coordinator.py:1133-1311`）。
- **release 成功**：`RESERVED → RELEASED` → 预留占用减少、已消费不变（`coordinator.py:1324-1365`）。
- **终态重复请求**：`CONSUMED`/`RELEASED` 重放返回已存签名收据，不再次变更状态（`coordinator.py:1153-1155,1344-1347`）。
- **reservation 超时但状态未知**：`UNRESOLVED`（实现决策）→ fail closed，转 `RECONCILIATION_REQUIRED`，不自动释放、不自动 commit；源码明确「No TTL and no automatic release exist」（`coordinator.py:1324`），与本决策一致。
- **配置变化**：`config_snapshot_id` 不匹配 → `AllocationAuthorityUnavailable("scope capacity snapshot is unavailable or stale")`（`coordinator.py:781-782,1082-1083`）；Snapshot 必须与之同口径，变化后旧 Snapshot 不得用于新配置授权。

### 4.3 B3 Snapshot Commitment（PROPOSED）

```
allocation_state_root_commit =
    hash_to_field(canonical_snapshot_encoding, DST_ALLOCATION_STATE)
```

- `canonical_snapshot_encoding`：TLV `tag(u8) ‖ len(u16BE) ‖ value`，tag 严格升序、未知/重复/缺失/尾随字节拒绝（对齐契约 §9.2 规则）。
- 字段顺序：B1 表顺序（`schema_version` → `snapshot_version` → `config_snapshot_id` → 计数/金额 → `scope_id` → `issued_at` → `expires_at`）。
- 整数宽度/字节序：`u8` schema；`u64BE` 版本/计数/金额/时间；ID 类 UTF-8 原始字节（不 NFC/NFD，契约 §9.2）。
- `snapshot_version` **进入**承诺（否则相同计数不同版本碰撞）；`config_snapshot_id` **进入**承诺（否则配置变化不改变承诺）。
- 语义碰撞防护：相同计数器但不同 `scope_id`/`config_snapshot_id`/`snapshot_version` 产生不同承诺；三态占用（RESERVED/CONSUMED）分别进入独立字段，避免「预留与已消费互换但计数相同」的碰撞。
- Fr 编码：32B 大端，`< r` 拒绝（契约 §5.2/§9.5）。
- 跨语言固定向量：**必需且 `NOT_YET_COMPUTED`**；不得直接复用测试中的 `allocation-state-001`。

### 4.4 B4 Snapshot 签名与信任根（PROPOSED + 阻塞）

- 签发主体：**独立 Coordinator Snapshot Signing Key**（`PROPOSED`）。理由：Snapshot 是状态权威断言，与 Resource Publisher（C1 Root）和 Runtime Binding Key（记录签名）职责不同，不得复用（任务 §4.5 禁止默认复用）。
- 签名算法：Ed25519（对齐项目既有签名体系）。
- 密钥身份来源：`coordinator_snapshot_key_id` + `key_epoch`，由可信配置发布。
- 公钥分发/轮换/信任根：**`UNRESOLVED`（阻塞）**。任务 §4.5 明确「如果 Registry/信任根仍未确定，明确标为阻塞项」。当前源码无 Coordinator Snapshot Key Registry，无独立信任根；与 PublisherKeyRegistry（C1）、Binding Key Registry（AUTH-C2-REG）均不同。冻结前不得宣称 Snapshot 可验证。

### 4.5 B5 当前性与抗重放（强制审查项，推荐方案 PROPOSED）

**问题**：仅靠 `snapshot_version >= last_seen_version` 不足——Runtime 可能尚未见过更新版本，
攻击者仍可重放一个签名有效但已过时的 Snapshot。

机制比较：

| 机制 | 可否单独证明当前 | 局限 |
|---|---|---|
| 1. Runtime 本地单调版本锚点 | 否 | 防回滚但不防「未见过的高版本旧快照」重放 |
| 2. Coordinator 在线读取当前 Snapshot | 部分 | 缩短窗口，但超时/缓存仍可能返回非当前值 |
| 3. Runtime challenge nonce + Coordinator 签名响应 | **是（在 Coordinator 在线且诚实前提下）** | 依赖 Coordinator 可达；nonce 必须绑定本次 operation_id |
| 4. Snapshot expiry / `issued_at` | 否 | 只排除过期，不区分「未过期但已被更新版本取代」 |
| 5. 组合 1+2+3+4 | 推荐 | 各机制互补，无单点假设 |

**推荐（机制 5 组合，PROPOSED）**：以机制 3 为核心、机制 1 为本地锚点、机制 2 为新鲜度来源、
机制 4 为有效期上限。

- challenge 由谁生成：**Runtime**，CSPRNG 生成 32B `snapshot_challenge_nonce`。
- 如何绑定 `operation_id`：Coordinator 对 `(nonce ‖ operation_id ‖ canonical_snapshot_bytes)` 签名；
  `operation_id` 进入签名覆盖字段，故 nonce 不可跨请求复用。
- Snapshot 签名覆盖字段：B1 全部字段 + `nonce` + `operation_id`（即 B3 承诺前像再拼接二者后签名）。
- 防跨请求重放：Runtime 只接受 nonce 与本次请求抛出值精确相等的签名响应；旧 Snapshot 的签名
  不含本次 nonce → 验证失败。
- 持久化已接受版本：Runtime 在 Lifecycle 表记录 `accepted_snapshot_version`（单调不减），
  与 `operation_id` 关联；后续请求 `version < 锚点` 拒绝（机制 1）。
- Coordinator 不可达：**fail closed**，不消费预算、不执行工具，转 `RECONCILIATION_REQUIRED`。
- 历史 Snapshot：签名有效但 nonce 不匹配或 version 回退 → 拒绝；符合当前性的历史快照只能
  在其签发有效期内且 nonce 命中时接受。
- 诚实边界：本方案在「Coordinator 在线且签名密钥未被攻陷」前提下提供当前性；**不声称**
  密码学可证明的全局当前性，亦不声称跨库原子性或 exactly-once。

### 4.6 B6 三库边界与失败窗口（保持现有边界，PROPOSED 处理策略）

保持 Coordinator Reservation DB / Gateway local state / Executor Execution Store 三库边界，
**不假设跨数据库原子事务**（契约 §13.5.3）。

| 失败窗口 | 处理策略 |
|---|---|
| Snapshot 获取超时 | fail closed；不进入 reserve；转 `RECONCILIATION_REQUIRED`，记审计 |
| Snapshot 签名验证失败 | 拒绝（`SNAPSHOT_SIGNATURE_INVALID`）；不消费、不执行 |
| reserve 超时 | 状态未知 → `RECONCILIATION_REQUIRED`；不重复 reserve（对齐契约 §13.5.1a `BUDGET_RESERVED` 行） |
| reserve 成功但 Gateway 本地写入失败 | 以 Coordinator 权威状态回读为准，不重复预留；Gateway 侧补记或转对账 |
| commit 超时 | `RECONCILIATION_REQUIRED`；不重复 commit；回读 reservation 状态分类 |
| release 超时 | 同上报不确定；不自动再次 release；人工/对账确认 |
| `EXECUTING` 崩溃 | 禁止盲目重试；转 `RECONCILIATION_REQUIRED`（契约 §13.5.1b/§13.5.2 第 4/5/6 行） |

`EXACTLY_ONCE_CLAIM = NOT_CLAIMED`（契约 §13.5.5）。

```
O3_DECISION:
  snapshot_schema: 13 字段最小可认证 Snapshot（B1 表）；snapshot_version ≠ global_sequence，
                   config_snapshot_id ≠ 状态版本；不得把计数器拼接称为已认证 Snapshot（PROPOSED）
  reservation_semantics: RESERVED +预留/−0；CONSUMED −预留/+消费；RELEASED −预留/+0（VERIFIED）；
                         超时状态未知 → RECONCILIATION_REQUIRED，不自动释放/commit
  commitment_preimage: TLV 严格升序 + u64BE + UTF-8 原始字节；snapshot_version 与 config_snapshot_id
                       均进入承诺；32B 大端 Fr < r（PROPOSED）；跨语言固定向量 NOT_YET_COMPUTED
  DST: DST_ALLOCATION_STATE（PROPOSED 名称占位）；长度/名称待冻结；不得复用 allocation-state-001
  signer: 独立 Coordinator Snapshot Signing Key + key_epoch（PROPOSED）；禁止复用 Publisher/Binding Key
  trust_root: UNRESOLVED — 无 Registry、无信任根；冻结前 Snapshot 不可验证（阻塞）
  freshness_protocol: 推荐 1+2+3+4 组合；核心为 Runtime CSPRNG nonce + Coordinator 签名响应，
                      nonce 与 operation_id 绑定；Coordinator 不可达 fail closed（PROPOSED）
  replay_protection: nonce 精确匹配 + 本地单调 accepted_snapshot_version 锚点 + expiry（PROPOSED）；
                     不声称密码学可证明的全局当前性
  runtime_failure_policy: 所有不确定窗口转 RECONCILIATION_REQUIRED；禁止盲目重试；不引入 exactly-once
  cross_database_recovery: 三库边界不变；以 Coordinator 权威状态回读分类，不假设跨库原子事务
  remaining_blockers: Signer/信任根/Registry；DST 冻结；跨语言固定向量；Trusted Call Context（见 O10）
```

---

## 5. D3-C — O10 Scope Commitment Semantics

### 5.1 C1 三种对象语义（VERIFIED 定义，PROPOSED 边界）

| 对象 | 语义 | 不得混用 |
|---|---|---|
| `scope_id` | 受信引用键（字符串），定位 Root 下 Scope 记录 | 不是承诺；不能由客户端值生成 `scope_commit` |
| `scope` | 终端 Scope 内容：`resource_active[bool]` + `resource_ids[Scalar]` + `blinding`，Poseidon 承诺（C1 `native.rs:77-95,399-425`） | 不是 id，不是 Grant v2 字段 |
| `scope_commit` | 契约 §9 AllocationBindingCommit tag `0x04` 的 32B 大端 Fr 槽位 | 不等于 C1 Poseidon `scope_commit_native` |

### 5.2 C2 Scope 权威来源（PROPOSED）

比较：
- 已验证 Resource Root Record 中的 Scope 内容：**唯一内容权威**（经 O9 C1 信任链验证）。
- 部署配置：提供 `resource_root_id`/`scope_id` 查表，不提供 Scope 内容本体。
- Execution Grant v2：VERIFIED 无完整 Scope 内容（仅 `subject_id/context_digest/allowed_tools`，`grants.py:245-281`）。
- Trusted Call Context Provider：**`UNRESOLVED`（阻塞）**——源码中不存在该组件；契约 §13 的
  Runtime Context Construction 为设计层（`IMPLEMENTATION_REQUIRED`）。

决策：`scope_commit` 的内容输入只能来自**已验证 Root 的 Scope**；`scope_id` 由受信 Grant/
配置解析并在 Root scope 列表中精确匹配（契约 §14.2，VERIFIED）；不得仅凭客户端 `scope_id`
生成 `scope_commit`。Grant v2 不含内容本身，故需要 Trusted Call Context Provider 才闭合。

### 5.3 C3 双承诺关系（PROPOSED）

```
C1 Poseidon scope_commit_native(scope)   —— 电路约束侧，绑定 credential scope 成员关系
Runtime Binding scope_commit = Fr(DST_SCOPE, canonical_scope_encoding)  —— Host/Runtime 绑定侧
```

- 二者**不是同一数值**，**不相等**；不得假设 Poseidon 承诺 == XMD/hash-to-field 承诺。
- 关系：分别承担「电路约束」与「Runtime Binding」职责；必须关联到**同一份规范化 Scope 数据**
  （同一 `resource_active`/`resource_ids`/`blinding` 输入）。等价性由 Host 在两端分别重算并比对
  是否对应同一 Scope 内容，而非要求两个承诺值相等。
- `DST_SCOPE`：`UNRESOLVED`（名称/长度待冻结；契约 §9.4 未列独立 scope DST）。

### 5.4 C4 Scope Canonical Encoding（PROPOSED，不改 C1 电路）

- Runtime 侧：TLV 严格升序；`resource_active` 以 bitset（每资源 1 bit，`u8` 对齐）编码；
  `resource_ids` 按 Fr 大端排序后编码，重复项拒绝；`blinding` 32B 大端 Fr；字段缺失 → 拒绝，
  不填充默认值；字符串（scope_id）UTF-8 原始字节（不做 NFC/NFD）。
- C1 侧：`Scope{resource_active, resource_ids, blinding}` 与 `scope_commit_native` 的 Poseidon
  布局为**已冻结电路语义**，本决策**不改变**它。
- 两套编码必须共享同一份规范化 Scope 数据源（同一 exporter），否则双承诺无法关联（C3）。

### 5.5 C5 Grant v2 是否扩展（PROPOSED）

| 方案 | 信任边界 | 兼容成本 | 风险 |
|---|---|---|---|
| A：Grant 不扩展，使用已验证 Root Scope + Trusted Call Context Provider | Scope 内容来自 C1 验证 Root；Grant 只提供引用键 | 低（不改 Grant 签名schema） | 依赖 Trusted Call Context Provider（当前不存在） |
| B：Grant 增加 Scope Commitment/必要字段，新版本重签 | Grant 自身携带内容承诺 | 高（新 Grant 版本 + 重签 + 验证链更新） | 扩大 Grant 协议；与「不扩范围」冲突 |

**推荐方案 A**（任务 §5.2「除非确有必要，不要扩大 Grant 协议」）。不扩展 Grant v2。

```
O10_DECISION:
  scope_authoritative_source: 已验证 Root 中的 Scope 内容为唯一内容权威；部署配置提供引用键；
                              Trusted Call Context Provider UNRESOLVED（阻塞）；不得用客户端 scope_id 生成承诺
  scope_id_semantics: 受信引用键，非承诺；在 Root scope 列表精确匹配，多义/缺失拒绝（VERIFIED 契约 §14.2）
  scope_canonical_encoding: Runtime TLV + bitset + 排序去重 resource_ids + 32B 大端 blinding（PROPOSED）；
                            C1 Poseidon 布局冻结不变；两套编码共享同一规范化数据源
  circuit_commitment: C1 Poseidon scope_commit_native，电路约束侧（VERIFIED）
  runtime_commitment: Fr(DST_SCOPE, canonical_scope_encoding)，32B 大端 Fr，Host 绑定侧（PROPOSED）
  relationship: 同一规范化 Scope 数据的两种不同承诺，职责分离；数值不相等，不假设 Poseidon==XMD（PROPOSED）
  grant_extension_required: 否 — 推荐方案 A，不扩展 Grant v2
  remaining_blockers: Trusted Call Context Provider；DST_SCOPE 冻结；跨语言固定向量；
                      Runtime↔C1 同 Scope 数据源的 exporter
```

---

## 6. D3-D — AUTH-C2-REG Trusted Binding Key Registry

### 6.1 D1 Registry Record（PROPOSED）

| 字段 | 类型 | 必要性 |
|---|---|---|
| `binding_key_id` | UTF-8 ID | 主键之一；对齐 `runtime_binding.py:101` |
| `key_epoch` | u64 > 0 | 主键之二；对齐契约 §9.3/§9.7 `key_epoch > 0` |
| `public_key` | Ed25519 32B | 验签公钥 |
| `valid_from` | u64 | 有效期起（含） |
| `valid_until` | u64 | 有效期止（不含），`> valid_from` |
| `revoked_at` | u64 / null | 撤销时刻；空表示未撤销 |
| `registry_version` | u64 | Registry 单调版本，供更新验证与快照 |

复合键 `(binding_key_id, key_epoch)` 唯一；同一 `binding_key_id` 允许多个 epoch（见 D3）。

### 6.2 D2 Registry Trust Root（PROPOSED + 阻塞）

- 发布者：可信 Backend（契约 §9.7.3「Trusted Binding Key Registry（受信 Backend 集合）」，VERIFIED 契约文本）。
- Runtime 信任方式：受信配置注入 Registry 签名公钥/根，离线可验证快照。
- Registry 独立签名：`PROPOSED`——对 `registry_version` + 全量 record 排序序列化签名，更新必须验证。
- 是否需要独立 Registry Signing Key：`PROPOSED 是`，与 Binding Signing Key、Publisher Key 分离。
- **阻塞（`UNRESOLVED`）**：源码中无 Registry、无信任根、无生产装配点；冻结前不可信任任何
  `binding_key_id + key_epoch` 解析。

### 6.3 D3 Key Rotation（PROPOSED）

- 同一 `binding_key_id` 允许多个 epoch；新旧 epoch 并存（重叠有效期）以支持平滑轮换。
- 历史 `RuntimeBindingRecordV1` 验证：按记录携带的 `(binding_key_id, key_epoch)` 查 Registry，
  只要该 epoch 记录存在、签发时在有效期内、且未撤销即可验证。
- 撤销后历史记录：**在撤销时刻之前签发的记录仍可验证**（撤销不追溯），撤销时刻之后的签发拒绝。
- 已签发但过期记录：`now > expires_at` → `RECORD_EXPIRED` 拒绝（对齐 §9.7.3，VERIFIED）。

### 6.4 D4 错误语义（VERIFIED 契约定义 + PROPOSED 触发条件）

| 错误码 | 触发条件 | 不得混淆 |
|---|---|---|
| `KEY_UNKNOWN` | `(binding_key_id, key_epoch)` 查无记录 | 非签名错误 |
| `KEY_REVOKED` | 记录存在但 `revoked_at` 非空且签发/验证在撤销后 | 非 `RECORD_EXPIRED` |
| `KEY_EPOCH_MISMATCH` | 记录 `key_epoch` 与 Registry 当前/记录期望 epoch 不符 | 非 `KEY_UNKNOWN` |
| `RECORD_EXPIRED` | `now > expires_at` 或 `issued_at` 在未来 | 非 key 类错误 |
| `SIGNATURE_INVALID`（补充） | key 有效但 Ed25519 验签失败 | 与 key 状态错误分离 |

### 6.5 D5 KMS/HSM 边界（PROPOSED）

| 方案 | 说明 |
|---|---|
| 受信配置发布 + 受控本地密钥 | 最小实现：Registry 公钥/根随可信配置发布，Binding 私钥存于受控本地密钥库 |
| KMS/HSM 管理 | 更高保障，但引入部署复杂度 |

**首版最小推荐**：受信配置发布 + 受控本地密钥；契约 §10 要求 `binding_key_id` 使用独立密钥，
不得复用 Gateway/Executor 密钥（VERIFIED）。本阶段不配置生产密钥、不部署 KMS/HSM。

```
AUTH_C2_REG_DECISION:
  registry_record: (binding_key_id, key_epoch) 复合键 + public_key + valid_from/until + revoked_at +
                   registry_version（PROPOSED）
  trust_root: 受信配置注入 Registry 签名根（PROPOSED）；源码无 Registry/信任根 → UNRESOLVED（阻塞）
  registry_update: 对 registry_version + 排序后全量记录签名；更新须验证签名与单调版本（PROPOSED）
  key_rotation: 同 id 多 epoch 并存；历史记录按携带 epoch 验证；撤销不追溯（PROPOSED）
  historical_verification: 撤销前签发仍可验；过期记录 RECORD_EXPIRED（VERIFIED 契约 §9.7.3）
  error_semantics: KEY_UNKNOWN / KEY_REVOKED / KEY_EPOCH_MISMATCH / RECORD_EXPIRED / SIGNATURE_INVALID 分离
  initial_key_management: 受信配置发布 + 受控本地密钥（PROPOSED）；不配置生产密钥、不部署 KMS/HSM
  remaining_blockers: Registry 实现与信任根冻结；Registry 更新签名；生产密钥治理
```

---

## 7. D3-E — Cross-field Consistency

### 7.1 字段可信来源映射（VERIFIED 契约 + PROPOSED 归属）

| 字段 | 来源 | 状态 |
|---|---|---|
| `agent_subject` | Web Backend Authentication → Trusted Agent Identity Resolution（服务端注册表）；进入 `identity_commit`（契约 §13/§9.3） | VERIFIED 契约；Provider 实现 IMPLEMENTATION_REQUIRED |
| `key_epoch`（identity_commit） | Trusted Agent Identity Resolution（agent registry），进入 `identity_commit` | VERIFIED 契约 §9.3/§10 |
| `key_epoch`（RuntimeBindingRecord） | Binding Key Registry（§6），进入 `RuntimeBindingRecordV1` tag `0x0B` | VERIFIED 字段；Registry UNRESOLVED |
| `lease_id` / `grant_id` / `operation_id` | Trusted Grant Resolution + Runtime Context Construction；Grant v2 含 `grant_id/lease_id/operation_id`（`grants.py:245-280`） | VERIFIED 代码字段 |
| `tool_name` / `tool_schema_hash` / `arguments_digest` | `ToolCallBinding`（`tool_binding.py:77-112`）；`arguments_digest = sha256(canonicalized arguments)` | VERIFIED 代码 |
| `resource_root_commit` | O9：`VerifiedRootRecord.resource_edge_root()` 经 XMD/hash-to-field 映射 | PROPOSED（DST 未冻结） |
| `allocation_state_root_commit` | O3：Coordinator Certified Snapshot | PROPOSED（信任根阻塞） |
| `scope_commit` | O10：已验证 Root Scope 的 Runtime 承诺 | PROPOSED（Provider 阻塞） |
| `amount` | `RuntimeAllocationAdmission.amount`；强制等于 `terminal_requested_cost` 与 `allocation_binding_commit.amount` | VERIFIED 契约 §13.6 |
| `lifecycle_id` | 16 字节 CSPRNG/单调计数（契约 §9.3），Runtime 生成并持久化，与 `operation_id` 绑定 | VERIFIED 契约；持久化 IMPLEMENTATION_REQUIRED |

### 7.2 amount 强制一致（VERIFIED 契约）

```
RuntimeAllocationAdmission.amount == terminal_requested_cost == allocation_binding_commit.amount
```

- Host 在调用 Proof Service 前重算三者并比较，不一致 → `ALLOCATION_AMOUNT_MISMATCH`（契约 §13.6，VERIFIED）。
- 禁止隐式单位换算/舍入/计价转换（契约 §13.6）。
- 实现标记：`IMPLEMENTATION_REQUIRED`（当前 `coordinator.py` 以 `amount_or_quota_unit` 记账，尚未见到
  与 `terminal_requested_cost` 的 Host 重算比较路径）。

### 7.3 幂等与 call_commit 一致性（VERIFIED 契约）

- 唯一键保持 `UNIQUE(operation_id)`；不使用 `(operation_id, call_commit)`，不把 `binding_digest`
  作为新唯一键替代（契约 §13.5/§10，VERIFIED）。
- 当前 `execution_store.py:33` 的 `executions` 表以 `operation_id` 为键、`binding_digest` 为绑定
  一致性字段，状态仅 `SUCCEEDED/FAILED`；本决策**不修改**该表。
- `call_commit` 仅作为已持久化的绑定一致性比较材料：
  - 相同 `call_commit` → 按 §13.5.1a 状态分流恢复原 Lifecycle（`PENDING/PROOF_VERIFIED/BUDGET_RESERVED/
    EXECUTING/RECONCILIATION_REQUIRED/SUCCEEDED/FAILED`），终态返回既有结果，中间态不伪装终态。
  - 不同 `call_commit` → 拒绝，`IDEMPOTENCY_CONFLICT`，不覆盖/不新建/不消费/不执行。
- 禁止：把 `call_commit` 当主键；把它描述为当前电路已证明字段（契约 §9.6/§14.5，VERIFIED）；
  把 Host/Runtime Commitment 称为 circuit-constrained。
- `lifecycle_id`：同一 `operation_id` 只允许一个 `lifecycle_id` 进入执行；不同 operation 不复用；
  参与防重放比较（契约 §9.3）。

---

## 8. D3-F — Final Decision Matrix

标注：`VERIFIED`（源码/冻结契约直接支持）、`REPORTED`（此前报告/任务包）、`PROPOSED`、`UNRESOLVED`。

| 决策 | 权威来源 | 规范化是否确定 | 验证方式是否确定 | 后续是否可实现 | 综合标注 |
|---|---|---|---|---|---|
| O9 | VERIFIED（C1 `VerifiedRootRecord.resource_edge_root`） | 前像结构 PROPOSED；DST UNRESOLVED | C1 验证 VERIFIED；桥接 PROPOSED | 需 DST 冻结 + bridge + 向量 | PROPOSED（部分 UNRESOLVED） |
| O3 | VERIFIED 计数/三态；Snapshot 签发主体 PROPOSED | schema/编码 PROPOSED；DST UNRESOLVED | 签名/当前性 PROPOSED；信任根 UNRESOLVED | 需 signer/信任根/freshness 实现 | PROPOSED（部分 UNRESOLVED） |
| O10 | VERIFIED Root Scope 权威 + Grant 无内容；Provider UNRESOLVED | 编码 PROPOSED；DST_SCOPE UNRESOLVED | 双承诺 PROPOSED；同数据源 exporter 未建 | 需 Provider + exporter + 向量 | PROPOSED（部分 UNRESOLVED） |
| AUTH-C2-REG | UNRESOLVED（无 Registry/信任根） | record PROPOSED | 错误语义 VERIFIED 契约；Registry 验证 UNRESOLVED | 需 Registry + 信任根 + 密钥治理 | UNRESOLVED（方案 PROPOSED） |
| Lifecycle | VERIFIED 契约状态机/幂等 | 状态字段 VERIFIED；`lifecycle_id` 持久化 IMPLEMENTATION_REQUIRED | call_commit 比较 VERIFIED；Producer 未建 | 需 call_commit Producer + 持久化 | VERIFIED 契约 / PROPOSED 实现 |

**最终状态：`PARTIALLY_DECIDED_WITH_EXPLICIT_BLOCKERS`**（见 §0 理由）。

### 8.1 后续实现依赖图

区分真正前置依赖与可并行项（非机械串行）：

```
                    ┌──────────────────────── 可并行前置（无相互依赖）────────────────────────┐
                    │                                                                        │
         [A] O9 Verified Root Projection          [B0] Snapshot Signer/信任根冻结             │
             (DST_RESOURCE + bridge + 向量)             (AUTH-C2-REG 的信任模型输入)          │
                    │                                        │                              │
                    │                            [B] O3 Certified Allocation Snapshot        │
                    │                                (schema + 签名 + freshness)              │
                    │                                        │                              │
                    └──────────────┬─────────────────────────┘                              │
                                   │                                                        │
                                   ▼                                                        │
                        [C] O10 Scope Resolution                                             │
                        (需 Trusted Call Context Provider — 阻塞)                             │
                                   │                                                        │
                                   ▼                                                        │
                   [D] AUTH-C2-REG（Registry + 信任根）◀── [B0] 信任模型（可并行准备）        │
                                   │                                                        │
                                   ▼                                                        │
                        [E] Trusted Call Context                                             │
                                   │                                                        │
                                   ▼                                                        │
                        [F] Canonical Commitments                                            │
                        (identity/operation/allocation_binding/lifecycle，依赖 A/B/C 前像)    │
                                   │                                                        │
                                   ▼                                                        │
                        [G] call_commit Producer                                             │
                                   │                                                        │
                                   ▼                                                        │
                        [H] Lifecycle Persistence（UNIQUE(operation_id)）                    │
                                   │                                                        │
                                   ▼                                                        │
                        [I] Runtime Gate Integration                                         │
```

真正前置依赖：
- A、B 是 C/F 的前置（提供 resource_root_commit / allocation_state_root_commit 前像）。
- C 是 F 的前置（提供 scope_commit 前像）。
- D 是 E/F 的前置（提供 binding_key_id/key_epoch 验签能力）。
- F 是 G 的前置；G 是 H/I 的前置。
- B0 可与 A/B/C 并行准备（Snapshot 与 Binding 共用信任根治理方法，但密钥分离）。

可并行项：
- A 与 B/B0 无相互依赖，可并行。
- D 的 Registry 数据结构设计与 C 的 Scope 编码设计可并行。
- 跨语言固定向量（O9/O3/O10）可在前像冻结后并行生成。

---

## 9. Remaining Blockers

| ID | 阻塞 | 影响范围 | 最小待决问题 |
|---|---|---|---|
| BLK-01 | `DST_RESOURCE` 名称/长度未冻结；与 Python 实际域 `P2_5_1_ID_V1` 冲突 | O9、F、G | Root 发布方与 Runtime 共同冻结 DST 与编码体系 |
| BLK-02 | C1 Rust → Python Root Bridge 未实现 | O9、F | 确定能力对象跨语言传输格式与 fail-closed 边界 |
| BLK-03 | Coordinator Snapshot Signer / 信任根 / Registry 不存在 | O3、B0、D | 冻结独立 Snapshot Key 信任模型 |
| BLK-04 | Trusted Call Context Provider 不存在 | O10、E | 确定 Provider 契约与 Scope 内容传递 |
| BLK-05 | `DST_SCOPE` / `DST_ALLOCATION_STATE` 未冻结 | O3、O10、F | 冻结 DST 与跨语言向量 |
| BLK-06 | Binding Key Registry 与信任根未实现 | AUTH-C2-REG、D | 冻结 Registry 发布/轮换/密钥治理 |
| BLK-07 | 跨语言固定向量 `NOT_YET_COMPUTED` | O9/O3/O10、F/G | 生成 RFC 9380 XMD 参考向量与 Rust/Python 双向比对 |
| BLK-08 | `call_commit` Producer 与 Lifecycle 持久化未实现 | G、H、I | 在保留 `UNIQUE(operation_id)` 下实现 Producer 与状态机 |

---

## 10. Non-goals 与安全边界（明确声明）

- 不实现任何功能：不实现 Root Bridge、Snapshot、Scope Provider、Registry、call_commit Producer、
  Lifecycle 表/状态机（任务 §10）。
- 不改冻结契约 `I1-3-B-runtime-zkp-binding-contract.md`、不改电路/Public Inputs/VK。
- 不改 Coordinator Reservation Ledger、ExecutionStore、Adapter；不改任何 Python/Rust 源码与测试。
- 不生成生产密钥、不部署 KMS/HSM、不引入占位 commitment/默认 epoch/虚构 Snapshot。
- 不把 Proof Bundle 自带字段当可信输入；不把签名收据当 Snapshot；不把 `call_commit` 当幂等键。
- 不声称 `call_commit` 是当前电路已证明字段；不把 Host/Runtime Commitment 称为 circuit-constrained。
- 不声称跨库原子性、exactly-once、密码学可证明的全局当前性、匿名性或 ZK 性质。
- 不改 `operation_id` 唯一幂等语义；所有实现项标记 `IMPLEMENTATION_REQUIRED`，等待独立审查。

---

## 11. 验收与交付自检

| 检查项 | 结果 |
|---|---|
| Git diff scope：仅新增本文件 | 待提交后核验（见最终报告） |
| 源码/测试/电路/VK/冻结契约零变化 | 待提交后核验 |
| 原审计 worktree 未变化 | REPORTED：`status --short` 空 |
| Publish Root HEAD 未变化 | REPORTED：仍为 `84fbb34…` |
| 新 worktree 提交后 clean | 待提交后核验 |
| 文档级任务，不执行代码测试 | `TESTS: DOCUMENT_ONLY` |
