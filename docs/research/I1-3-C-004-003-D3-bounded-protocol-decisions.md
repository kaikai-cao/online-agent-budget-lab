# I1.3-C-004-003-D3 — Bounded Protocol Decisions

> 协议决策收敛阶段的独立决策记录。本文件**只做有边界的协议决策**，不实现任何功能，
> 不修改冻结契约、电路、Public Inputs 或 VK。所有结论按证据强度分级标注：
> `VERIFIED`（本次独立复核的源码/冻结契约直接支持）、`REPORTED`（此前任务报告或任务包
> 给定事实，尚未独立复核）、`PROPOSED`（本次提出的协议方案）、`UNRESOLVED`（缺少证据
> 或决策）、`IMPLEMENTATION_REQUIRED`（决策已定但代码中尚不存在）。
> **PROPOSED 不得被读作 VERIFIED。**
>
> **版本**：D3 首轮（parent `dd1cf4c…`，commit `a537d3d…`）→ **D3-R1**（parent
> `a537d3d…`，分支 `i1-3-c-impl-004-003-d3-r1-protocol-clarifications`）。R1 仅处理四项
> 有界澄清：① O3 Snapshot 绑定 `lease_id`；② O3 版本锚点作用域（request-level 与
> state-level 分离）；③ O3 Snapshot 读取一致性与 nonce 签名语义；④ O10 `scope_id` 不属于
> Scope 内容承诺、Runtime 与 C1 共享规范化 Scope 数据。全部修正记录在 §12 Revision Notes。
> 原始 O9 / AUTH-C2-REG / Cross-field / Lifecycle 决策未重新设计。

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

最终状态：**`PARTIALLY_DECIDED_WITH_EXPLICIT_BLOCKERS`**（D3 首轮结论，保留历史记录）。

理由：四项阻塞的**决策方向均已收敛到可独立审查程度**（权威来源、职责边界、失败语义、
当前性协议、幂等一致性均有明确方案），但 `DST_RESOURCE` 名称（O9）、Snapshot 签发主体与
信任根（O3）、Trusted Call Context Provider（O10）、Binding Key Registry 发布/信任根
（AUTH-C2-REG）四类关键信息仍缺冻结证据。按任务 §0「不得为了达到 READY 而强行填补
证据缺口」与 §10「如果 Registry/信任根仍未确定，明确标为阻塞项」，不宣布
`DECISIONS_READY_FOR_INDEPENDENT_REVIEW`。

> **D3-R1 更新**：本节基线为 D3 首轮（parent `dd1cf4c…`）的记录，保留不改。R1
> （parent `a537d3d…`）只做四项有界澄清，当前状态见 §8 与 §12（目标
> `READY_FOR_INDEPENDENT_REVIEW`）。四项修正未填补上述证据缺口，未改变首轮结论。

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
| **`lease_id`** | **是（R1 新增）** | **Coordinator `leases.lease_id`（`TEXT PRIMARY KEY`，`coordinator.py:149`），reservation 签名收据 payload 亦含 `lease_id`（`:1099`）；与已验证 Grant 的 `lease_id`（`grants.py:34,245`）同源比对** | **不随消费变；随 Grant 注册确定** | **进入 canonical encoding 与签名覆盖；Runtime 与已验证 Grant 的 `lease_id` 精确比较（§4.2a）** | **缺失/不匹配/未知 Lease → fail closed 拒绝；一个 Snapshot 只代表一个 Lease** |
| `lease_used_count` | 是 | Coordinator `leases.used_count`（`:156`） | commit 时 +1（`:1248-1249`） | 签名覆盖 | 按 lease 维度对账 |
| `lease_reserved_amount` | 是（字段名按现状保留） | Coordinator 按 lease 的 `RESERVED` 占用 | reserve +，commit/release − | 签名覆盖 | **口径澄清（VERIFIED）**：源码 Lease 维度 RESERVED 占用为 `COUNT(*)` 计数（`coordinator.py:1067-1071`，单位 = quota unit 个数），**非金额**；Scope 维度才是 `SUM(amount)` 金额（`:1084-1089`）。字段名 `lease_reserved_amount` 沿用 D3 命名但语义为「预留计数」。不得把两口径混用或当作同单位 |
| `scope_allocated` | 是 | Coordinator `allocation_scopes.allocated` | commit 时 +amount | 签名覆盖 | 已消费口径 |
| `scope_reserved_amount` | 是 | Coordinator 按 scope 汇总 RESERVED `amount` | reserve +，commit/release − | 签名覆盖 | 源码 `coordinator.py:783-788` 口径 |
| `next_global_sequence` | 是（诊断/绑定） | Coordinator `budget_meta` | 每次分配 +1 | 签名覆盖 | 不是 snapshot_version；不可单独作新鲜度 |
| `scope_id` | 是 | 受信 Grant/配置 | 不随消费变 | 与请求 scope 精确匹配 | 多义或无匹配则拒绝 |
| `issued_at` | 是 | Coordinator 签发器 | 每次签发 | `now >= issued_at` | 仅配合 expiry 使用 |
| `expires_at` | 是 | Coordinator 签发器 | 每次签发 | `now < expires_at` | 只排除过期，不证明当前 |

**字段数（R1 修订）**：上表共 **14 字段**（R1 新增 `lease_id`；原 13 字段保留）。逐字段计数：
`snapshot_schema_version`、`snapshot_version`、`config_snapshot_id`、`global_used_count`、
`global_reserved_amount`、`lease_id`、`lease_used_count`、`lease_reserved_amount`、
`scope_allocated`、`scope_reserved_amount`、`next_global_sequence`、`scope_id`、
`issued_at`、`expires_at`。

实现标记：`IMPLEMENTATION_REQUIRED`。不得把「计数器拼接」直接称为已认证 Snapshot；
必须经 B3 canonical encoding + B4 签名 + B5 当前性协议后才具备认证语义。

### 4.2a B2-L Lease 身份绑定与单 Lease 范围（R1 新增，PROPOSED）

D3 首轮 Snapshot 含 `lease_used_count`/`lease_reserved_amount` 却未标识其所属 Lease，无法与
本次已验证 Grant 形成绑定。R1 修订如下：

1. **`lease_id` 可信来源（VERIFIED 字段、PROPOSED 绑定规则）**：Coordinator `leases` 表
   主键 `lease_id`（`coordinator.py:149`）；reservation 记录亦带 `lease_id`（`:228`）且签名
   收据 payload 含 `lease_id`（`:1099`）；Grant v2 含 `lease_id`（`grants.py:34,245-251`）并
   进入 `grant_digest` 签名内容。三个来源必须由**同一已验证 Grant** 贯通，Snapshot 的
   `lease_id` 由 Coordinator 从该 Grant 注册的 Lease 状态产生，**不得**取自客户端请求参数。
2. **进入 canonical encoding 与 commitment（PROPOSED）**：`lease_id` 作为 UTF-8 原始字节
   TLV 字段进入 B3 `canonical_snapshot_encoding`（固定 tag 顺序，位于 `global_reserved_amount`
   之后、`lease_used_count` 之前），因此进入 `allocation_state_root_commit` 与 B4 签名覆盖。
3. **Runtime 比较规则（PROPOSED）**：Runtime 从**已验证 Grant v2**（含签名，验签通过）取
   `grant.lease_id`，与 Snapshot 的 `lease_id` 做**精确字符串相等**比较（不 NFC/NFD 归一化，
   对齐契约 §9.2 ID 类编码）；相等才接受，随后 `lease_used_count`/`lease_reserved_amount`
   才被视为属于本次授权 Lease。
4. **拒绝语义（PROPOSED，fail closed）**：`SNAPSHOT_LEASE_MISMATCH`（Snapshot.lease_id ≠
   Grant.lease_id）、`SNAPSHOT_LEASE_MISSING`（字段缺失或空）、`LEASE_UNKNOWN`（Coordinator
   回读该 lease 不存在或 `state != ACTIVE`，对齐 `coordinator.py:1044-1061` 的
   `LeaseNotRegistered`/`LeaseInactive`）→ 均拒绝进入 reserve，转 `RECONCILIATION_REQUIRED`。
5. **多 Lease 范围（PROPOSED）**：本 Snapshot **恰好代表一个 Lease**
   （`Snapshot represents exactly one Lease`）。一个 Snapshot 的 Lease 计数只对应其唯一
   `lease_id`。聚合多个 Lease 需另立多 Lease Snapshot schema，**不得**在当前单 Lease schema
   中隐式混用（否则 `lease_used_count`/`lease_reserved_amount` 语义不明）。
6. **未决（UNRESOLVED）**：Coordinator 当前**没有** Snapshot 签发 API，也**没有**以指定
   `lease_id` 导出单 Lease 计数的一致性读取路径；§4.2a 的比较与拒绝规则为协议决策，
   对应能力标记 `IMPLEMENTATION_REQUIRED`。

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
- 字段顺序（R1 修订为 14 字段）：B1 表顺序（`schema_version` → `snapshot_version` → `config_snapshot_id` → `global_used_count` → `global_reserved_amount` → **`lease_id`** → `lease_used_count` → `lease_reserved_amount` → `scope_allocated` → `scope_reserved_amount` → `next_global_sequence` → `scope_id` → `issued_at` → `expires_at`）。TLV tag 严格升序，固定 tag 值域由实现冻结（不复用任何既有协议 tag 空间）。
- 整数宽度/字节序：`u8` schema；`u64BE` 版本/计数/金额/时间；ID 类（含 `lease_id`/`scope_id`/`config_snapshot_id`）UTF-8 原始字节（不 NFC/NFD，契约 §9.2）。
- `snapshot_version` **进入**承诺（否则相同计数不同版本碰撞）；`config_snapshot_id` **进入**承诺（否则配置变化不改变承诺）；**`lease_id` 进入承诺**（R1，否则不同 Lease 的相同计数产生语义碰撞）。
- 语义碰撞防护：相同计数器但不同 `scope_id`/`config_snapshot_id`/`snapshot_version` 产生不同承诺；三态占用（RESERVED/CONSUMED）分别进入独立字段，避免「预留与已消费互换但计数相同」的碰撞。
- Fr 编码：32B 大端，`< r` 拒绝（契约 §5.2/§9.5）。
- 跨语言固定向量：**必需且 `NOT_YET_COMPUTED`**；不得直接复用测试中的 `allocation-state-001`。

### 4.4 B4 Snapshot 签名与信任根（PROPOSED + 阻塞）

- 签发主体：**独立 Coordinator Snapshot Signing Key**（`PROPOSED`）。理由：Snapshot 是状态权威断言，与 Resource Publisher（C1 Root）和 Runtime Binding Key（记录签名）职责不同，不得复用（任务 §4.5 禁止默认复用）。
- 签名算法：Ed25519（对齐项目既有签名体系）。
- 密钥身份来源：`coordinator_snapshot_key_id` + `key_epoch`，由可信配置发布。
- 公钥分发/轮换/信任根：**`UNRESOLVED`（阻塞）**。任务 §4.5 明确「如果 Registry/信任根仍未确定，明确标为阻塞项」。当前源码无 Coordinator Snapshot Key Registry，无独立信任根；与 PublisherKeyRegistry（C1）、Binding Key Registry（AUTH-C2-REG）均不同。冻结前不得宣称 Snapshot 可验证。

### 4.5 B5 当前性与抗重放（强制审查项，R1 重写）

**问题**：仅靠 `snapshot_version >= last_seen_version` 不足——Runtime 可能尚未见过更新版本，
攻击者仍可重放一个签名有效但已过时的 Snapshot。D3 首轮把 `accepted_snapshot_version` 写在
`Lifecycle(operation_id)` 内，只能在单 operation 内维护锚点；不同 operation 之间（A 见过 v100、
B 首次见到 v80）仍可跨 operation 回滚。R1 把问题拆为**两个独立机制**：

#### B5-R. Request-level Replay Protection（防跨请求复用响应）

- 目标：证明「本次签名响应对应本次请求」，不证明全局状态当前。
- challenge 由 **Runtime** 用 CSPRNG 生成（≥128 bit 熵，建议 32B `snapshot_challenge_nonce`），
  **一次性**使用（每请求新 nonce，用后即弃，不跨 operation 复用）。
- nonce 与 `operation_id` 强绑定：Coordinator 签 `(nonce ‖ operation_id ‖ lease_id ‖
  canonical_snapshot_bytes)`；nonce 覆盖进签名，且**一个 nonce 只能属于一个 operation_id**——
  Runtime 校验响应 nonce == 本次请求抛出值，且响应 operation_id == 本次 operation_id，
  任一不等 → `SNAPSHOT_NONCE_MISMATCH` / `SNAPSHOT_OPERATION_MISMATCH` 拒绝。
- 旧 Snapshot 的签名不含本次 nonce → 验证失败，无法跨请求重放。
- 状态：**PROPOSED**（实现标记 `IMPLEMENTATION_REQUIRED`）。

#### B5-S. State-level Rollback Protection（防跨 operation 版本回退）

机制比较：

| 机制 | 可否防跨 operation 回滚 | 局限 |
|---|---|---|
| 1. Runtime 全局单调版本锚点（单实例） | 是（单实例内） | 多实例各自维护、互不知晓；实例重启后持久化失败则失效 |
| 2. 按 Coordinator + Lease 维护锚点 | 是（按 Lease 维度） | 需可信持久化；与单 Lease Snapshot 语义契合 |
| 3. 按 Coordinator + Lease + Scope 维护锚点 | 是（更细粒度） | 粒度更细但存储/同步成本更高；Scope 变更需额外处理 |
| 4. 多 Runtime 实例共享持久化锚点 | 是（跨实例） | 需要共享存储与并发单调更新能力；当前架构无此组件 |

**R1 推荐（PROPOSED）**：**按 (coordinator_id, lease_id) 维护全局单调版本锚点**，锚点存放于
**Coordinator 权威侧的可信持久化状态**（而非 Runtime 本地 Lifecycle 表），由 Coordinator 在
签发 Snapshot 时以 `BEGIN IMMEDIATE` 串行事务完成「读当前锚点 → 比较/更新 → 签名」。
选择理由：① Snapshot 是单 Lease 的（§4.2a），`(coordinator_id, lease_id)` 与其授权边界一致；
② 锚点放 Coordinator 权威侧天然解决多 Runtime 实例互不知晓的问题（所有实例收到的响应都由
同一权威锚点约束；**Runtime 不读取也不验证该内部锚点**）；
③ `scope_id` **不**参与锚点索引——Scope 是 Lease 内的资源子集，版本由 Lease 级 Snapshot
整体推进，按 Scope 拆分会使同一 Snapshot 产生多个锚点、引入不一致。
④ Coordinator 的 `BEGIN IMMEDIATE` 串行化写事务（`coordinator.py:260,1010,1139` 等）已提供
在同一 SQLite 库内做单调锚点更新的事务原语（`IMPLEMENTATION_REQUIRED`：当前无锚点字段）。

**职责边界（R1-FINAL 统一，PROPOSED）——锚点比较/更新是 Coordinator 的内部职责**：

| 主体 | 职责 |
|---|---|
| **Coordinator** | ① 在权威状态存储中读取当前单调锚点；② 比较待签发 Snapshot 版本与锚点；③ 按既定协议执行单调更新；④ 确保更新与 Snapshot 状态读取遵守 §4.5 B5-C 的事务边界；⑤ 只签发符合锚点约束的 Snapshot 响应 |
| **Runtime** | ① 验证 Coordinator 签名；② 验证 nonce / operation_id / lease_id 与本次请求匹配；③ 验证 Snapshot 有效期及既定字段一致性；④ 拒绝签名无效、请求绑定不匹配、过期或其他协议校验失败的响应 |

**Runtime 不得声称能够独立读取或验证 Coordinator 内部未暴露的锚点**。若未来需要 Runtime 独立
比较锚点，必须另行定义经过认证的锚点读取接口及其信任机制——这**不属于**本任务范围，也不得
借本轮澄清引入。request-level nonce replay protection 与 state-level anchor rollback protection
**仍然分离**，不合并；`operation_id` 不作为新的状态锚点索引；单调锚点**不**自动提供跨数据库
原子性。

必须回答的八项（R1）：
1. **唯一作用域**：`(coordinator_id, lease_id)`；`coordinator_id` 来自 `budget_meta`（`:131`），
   `lease_id` 来自已验证 Grant。
2. **`lease_id` 参与锚点索引**：是（唯一 Lease 维度）。
3. **`scope_id` 参与锚点索引**：否（理由见上）。
4. **不同 operation 共享已接受版本**：通过同一 `(coordinator_id, lease_id)` 锚点；**由
   Coordinator 在签发前**把待签发 Snapshot `snapshot_version` 与该锚点比较，`< 锚点` →
   拒绝签发（`SNAPSHOT_VERSION_ROLLBACK` 在 Coordinator 侧触发，签名响应不释放）。Runtime
   只验签与请求绑定，**不读取该内部锚点**。
5. **多 Runtime 实例**：因锚点存放于共享的 Coordinator 权威侧、由 Coordinator 串行事务更新，
   各实例收到的签名响应都由同一单调锚点约束；**不**依赖各实例本地 Lifecycle 表，各实例
   **不**读取或维护锚点副本。
6. **本地持久化失败 fail closed**：Coordinator 锚点持久化失败（写事务异常 / COMMIT 失败）→
   回滚、丢弃待释放响应（见 §4.5 B5-C）、不签发；Runtime 收不到有效响应 → fail closed 转
   `RECONCILIATION_REQUIRED`。
7. **Coordinator / 共享锚点不可用**：fail closed，不消费预算、不执行工具。
8. **锚点更新与 Lifecycle 状态更新是否同一事务**：**不需要同一事务**。锚点在 Coordinator DB
   随 Snapshot 签发更新；Lifecycle 在 Runtime/Executor Execution Store，两者分属三库边界
   （§4.6），**不假设跨库原子事务**。一致性由「nonce 请求绑定 + 锚点单调 + 签名」保证，
   不声称跨库原子性。

**未决（UNRESOLVED / 部署前提）**：多 Runtime 实例共享锚点的方案要求所有实例信任**同一个**
Coordinator 权威库并可达；若部署为多 Coordinator 分片且无共享锚点存储，则跨实例防回滚
`SNAPSHOT_CURRENTNESS = NOT_ESTABLISHED`，须另立共享单调存储（如独立共识/单调计数器服务）。
当前架构无此组件，记为部署前提与未解决风险，不猜测。

#### B5-C. Snapshot 读取一致性与 nonce 签名语义（R1 新增，强制审查项）

Nonce 绑定只证明响应对应本次请求，**不能自动证明 Snapshot 来自一致、最新的权威状态**。
读取一致性分析（基于 SQLite 实际行为，VERIFIED）：

- Coordinator 连接为 `sqlite3.connect(..., isolation_level=None)`（autocommit，
  `coordinator.py:110`），WAL 模式（`:127`），`PRAGMA synchronous=FULL`（`:114`），
  `busy_timeout=30000`/`timeout=30.0`（`:110,112`）。写路径用 `BEGIN IMMEDIATE` 串行化
  （`:260,292,326,350,383,455,527,681,1010,1139` 等），即在事务开始时即获取 RESERVED 锁，
  期间其它写者阻塞；读路径部分用 `BEGIN`（deferred，`get_lease_for_gateway :434`，
  读事务 `:876`）。
- **R1 推荐读取协议（PROPOSED）**：Snapshot 签发必须在**单个 `BEGIN IMMEDIATE` 写事务**内完成
  全部字段读取（复用现有串行化原语），即：
  - 读取开始点：`BEGIN IMMEDIATE` 成功获取写锁的时刻；
  - 读取结束点：同一事务内完成所有 SELECT + 锚点比较/更新 + 签名后在 `con.commit()` 前；
  - 一致性保证：事务持有写锁期间，并发 `reserve/commit/release` 的写事务被阻塞，所有字段
    （global/lease/scope/reservation 计数、anchor）来自同一数据库快照，不允许拼接不一致读取；
  - 并发状态变化：被写锁串行化，读取期间不会有其它写者改变状态；WAL 下读事务看到事务开始
    时的一致快照；
  - `snapshot_version` 与读取状态对应：同一事务内从锚点单调 +1 生成，与本次读取的字段集合
    一一对应（字段与版本同事务签发）；
  - 禁止使用缓存/异步快照填充任何字段（Coordinator 缓存不得用于当前性响应）。
- **签名覆盖范围（PROPOSED）**：`SnapshotResponse = { canonical_snapshot_bytes,
  snapshot_challenge_nonce, operation_id, lease_id, snapshot_version, coordinator_signature }`；
  `coordinator_signature = Ed25519_sign(SK_snapshot, "SNAPSHOT_RESPONSE_V1" ‖ nonce ‖
  operation_id ‖ lease_id ‖ snapshot_version ‖ canonical_snapshot_bytes)`。签名覆盖 B1 全部
  14 字段（经 canonical_snapshot_bytes）+ nonce + operation_id + lease_id + version 显式重复
  绑定（防字段替换）。**Runtime 验证范围**：验签 + nonce 精确匹配 + operation_id 匹配 +
  lease_id 与 Grant 匹配 + `now ∈ [issued_at, expires_at)` + 既定字段一致性，任一失败 fail closed。
  **锚点单调比较由 Coordinator 在签发前完成（§4.5 B5-S），不属于 Runtime 验证范围**；Runtime
  不读取未暴露的 Coordinator 内部锚点，也不声称仅凭签名即可证明 Snapshot 在全局范围内绝对最新。
- **错误语义（PROPOSED）**：`SNAPSHOT_FETCH_TIMEOUT` / `SNAPSHOT_DB_READ_FAILED` /
  `SNAPSHOT_SIGNATURE_INVALID` / `SNAPSHOT_NONCE_MISMATCH` / `SNAPSHOT_OPERATION_MISMATCH` /
  `SNAPSHOT_LEASE_MISMATCH` / `SNAPSHOT_VERSION_ROLLBACK` / `SNAPSHOT_EXPIRED` → 均 fail closed，
  转 `RECONCILIATION_REQUIRED`，与具体错误码分离，不吞并。

**事务提交与签名响应释放（R1-FINAL 新增，PROPOSED）**：签名计算可在事务内完成，但签名响应的
「释放」严格晚于 `COMMIT` 成功。执行序列：

```
BEGIN IMMEDIATE
    read authoritative snapshot fields        # 读权威 Snapshot 字段
    validate lease and request binding         # 校验 lease 与请求绑定
    read and compare monotonic anchor          # 读并比较单调锚点（Coordinator 内部职责，§4.5 B5-S）
    update monotonic anchor                    # 单调更新锚点
    construct canonical snapshot response      # 构造 canonical 响应
    compute response signature                 # 计算响应签名（内部结果，未释放）
COMMIT                                         # 提交成功是释放签名响应的前置条件

Only after successful COMMIT:
    release signed response to Runtime          # 仅提交成功后才释放
```

具体约束（PROPOSED）：
1. 签名可以在数据库事务内部计算。
2. 在事务提交成功前，签名响应必须保持为**未释放的内部结果**（不返回、不缓存为成功、不对外可见）。
3. `COMMIT` 成功后，才允许将签名响应返回给 Runtime。
4. 若读取、校验、锚点更新、签名计算或事务提交任一失败，必须**丢弃本次待释放响应**。
5. 提交失败或提交结果不确定时，不得把签名响应作为成功结果返回。
6. 不得通过回滚后继续使用此前计算的签名响应（回滚即作废，签名不跨事务复用）。

必须区分的失败情形（均 fail closed、不释放签名响应）：

| 失败情形 | 处理 |
|---|---|
| 事务开始失败（`BEGIN IMMEDIATE` 未获得写锁） | 不进入读取；不释放响应；转 `RECONCILIATION_REQUIRED` |
| 权威 Snapshot 读取失败 | 回滚；丢弃响应；`SNAPSHOT_DB_READ_FAILED` |
| 锚点比较失败（版本 `< 锚点`） | 回滚；丢弃响应；`SNAPSHOT_VERSION_ROLLBACK` |
| 锚点更新失败 | 回滚；丢弃响应；转 `RECONCILIATION_REQUIRED` |
| 签名计算失败 | 回滚；丢弃响应；转 `RECONCILIATION_REQUIRED` |
| `COMMIT` 明确失败 | 回滚；丢弃响应；不释放；转 `RECONCILIATION_REQUIRED` |
| `COMMIT` 结果不确定 | **fail closed**；不得视为成功、不得释放响应；转 `RECONCILIATION_REQUIRED` |

本任务不新增恢复协议或重试机制。该机制**不**解决 Coordinator 与 Runtime Lifecycle 数据库之间的
跨库原子性（三库边界见 §4.6）；不声称 exactly-once。

- **诚实边界（强制）**：本方案在「Coordinator 在线、签名密钥未攻陷、读取在 `BEGIN IMMEDIATE`
  事务内一致、锚点持久化成功」前提下提供**请求绑定 + 一致读取 + 单调防回滚**；
  **不声称**密码学可证明的全局当前性、跨库原子性或 exactly-once。若无法证明读取一致性或
  当前性（例如改用缓存/异步读取），则 `SNAPSHOT_CURRENTNESS = NOT_ESTABLISHED`，不得把
  Snapshot 用于当前预算授权。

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
  snapshot_schema: 14 字段最小可认证 Snapshot（B1 表，R1 新增 lease_id）；单 Lease 范围
                   （Snapshot represents exactly one Lease）；snapshot_version ≠ global_sequence，
                   config_snapshot_id ≠ 状态版本；不得把计数器拼接称为已认证 Snapshot（PROPOSED）
  lease_binding: lease_id 来自 Coordinator leases.lease_id + 已验证 Grant.lease_id 同源比对；
                 进入 canonical encoding/commitment/签名；Runtime 精确字符串比较；
                 mismatch/missing/unknown → fail closed（PROPOSED；能力 IMPLEMENTATION_REQUIRED）
  reservation_semantics: RESERVED +预留/−0；CONSUMED −预留/+消费；RELEASED −预留/+0（VERIFIED）；
                         Lease 维度 RESERVED 为 COUNT(*)、Scope 维度为 SUM(amount)（VERIFIED，口径不混用）；
                         超时状态未知 → RECONCILIATION_REQUIRED，不自动释放/commit
  commitment_preimage: TLV 严格升序 + u64BE + UTF-8 原始字节（含 lease_id）；snapshot_version、
                       config_snapshot_id、lease_id 均进入承诺；32B 大端 Fr < r（PROPOSED）；
                       跨语言固定向量 NOT_YET_COMPUTED
  DST: DST_ALLOCATION_STATE（PROPOSED 名称占位）；长度/名称待冻结；不得复用 allocation-state-001
  signer: 独立 Coordinator Snapshot Signing Key + key_epoch（PROPOSED）；禁止复用 Publisher/Binding Key
  trust_root: UNRESOLVED — 无 Registry、无信任根；冻结前 Snapshot 不可验证（阻塞）
  freshness_request_level: Runtime CSPRNG 一次性 nonce（≥128bit）→ Coordinator 签
                           (nonce‖operation_id‖lease_id‖canonical_snapshot_bytes)；
                           nonce/operation 精确匹配防跨请求重放（PROPOSED）
  freshness_state_level: 单调锚点作用域 = (coordinator_id, lease_id)，存放 Coordinator 权威侧、
                         BEGIN IMMEDIATE 串行更新；scope_id 不参与锚点索引；多实例共享同一权威锚点；
                         锚点读/比较/更新/签发均为 Coordinator 内部职责，Runtime 只读签名+请求绑定、
                         不读内部锚点；跨分片无共享锚点 → SNAPSHOT_CURRENTNESS = NOT_ESTABLISHED
                         （PROPOSED + 部署前提）
  read_consistency: 单 BEGIN IMMEDIATE 写事务内读全部字段 + 比较/更新锚点 + 签名，字段来自同一
                    DB 快照；禁止缓存/异步快照填充；snapshot_version 与读取状态同事务签发；
                    签名响应仅在 COMMIT 成功后释放，提交失败/不确定均 fail closed 丢弃（PROPOSED）
  signature_scope: Ed25519 签 "SNAPSHOT_RESPONSE_V1"‖nonce‖operation_id‖lease_id‖version‖
                   canonical_snapshot_bytes；Runtime 验签+nonce+operation+lease+expiry，
                   锚点比较由 Coordinator 签发前完成（PROPOSED）
  replay_protection: 请求级 nonce 匹配 + 状态级 (coordinator_id,lease_id) 单调锚点 + expiry（PROPOSED）；
                     不声称密码学可证明的全局当前性
  runtime_failure_policy: 所有不确定窗口转 RECONCILIATION_REQUIRED；禁止盲目重试；不引入 exactly-once
  cross_database_recovery: 三库边界不变；锚点更新与 Lifecycle 更新不同事务，不假设跨库原子事务
  remaining_blockers: Signer/信任根/Registry；DST 冻结；跨语言固定向量；Trusted Call Context（见 O10）；
                      多 Runtime 实例共享锚点的部署前提（SNAPSHOT_CURRENTNESS）
```

---

## 5. D3-C — O10 Scope Commitment Semantics

### 5.1 C1 三种对象语义（VERIFIED 定义，PROPOSED 边界）

| 对象 | 语义 | 不得混用 |
|---|---|---|
| `scope_id` | 受信**引用键/查找标识**（lookup/reference identifier），定位 Root 下 Scope 记录 | **不是 Scope 内容，不进入 `DST_SCOPE` 承诺前像（R1 明确）**；不能由客户端值生成 `scope_commit` |
| `scope` | 终端 Scope **授权内容**：C1 实际为 6 字段（见 §5.4，R1 修正），Poseidon 承诺（C1 `native.rs:77-84,399-425`） | 不是 id，不是 Grant v2 字段 |
| `scope_commit` | 契约 §9 AllocationBindingCommit tag `0x04` 的 32B 大端 Fr 槽位，对**授权内容**的承诺 | 不等于 C1 Poseidon `scope_commit_native` |

**R1 边界原则（PROPOSED）**：`scope_id = lookup/reference identifier`、
`scope = authorization content`、`scope_commit = commitment to authorization content`。
`scope_id` **MUST NOT be included in scope content commitment**——它不进入 `DST_SCOPE` 前像。
`scope_id` 仍用于：① Root Scope 查找；② 请求与受信配置/Grant 的精确匹配；③ 多义/缺失拒绝；
④ 请求与受信配置一致性检查（契约 §14.2）。把这些职责混入内容承诺会造成「同一内容不同 id
得到不同承诺」或「id 相同内容不同却承诺相同」两类语义错误。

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

### 5.4 C4 Scope Canonical Encoding（R1 重写，不改 C1 电路）

#### 5.4.1 C1 Scope 实际语义（本次独立复核，VERIFIED）

源码 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs` 显示 C1 Scope **不是 3 字段**：
D3 首轮记录的 `Scope{resource_active, resource_ids, blinding}` 不完整。实际结构（`:77-84`）：

```
Scope {
  op_bits:         [bool; OP_UNIVERSE=2],        // :20
  target_bits:     [bool; TARGET_UNIVERSE=3],    // :21
  role_bits:       [bool; ROLE_UNIVERSE=2],      // :22
  resource_active: [bool; MAX_RESOURCE_SET_CAPACITY=8],  // :19
  resource_ids:    [Scalar; 8],
  blinding:        Scalar,
}
```

`scope_commit_native` 的 Poseidon 输入顺序（`:399-425`，已冻结电路语义）：

```
poseidon(DOMAIN_SCOPE, SCHEMA,
         op_set_commit, target_set_commit, resource_set_commit, role_set_commit, blinding)
其中各 set_commit = poseidon(domain, SCHEMA, bool_mask(bits))（op/target/role）
resource_set_commit = 累加 8 槽位的 poseidon 链（见下）
```

关键核实结果：

| 核实项 | C1 实际行为（VERIFIED） | 证据 |
|---|---|---|
| `resource_active` 索引语义 | 8 槽位**按原始索引** `for i in 0..8` 迭代，每槽 `resource_active[i]` 与 `resource_ids[i]` 都进入 Poseidon 链 | `native.rs:383-390` |
| `resource_ids` 输入顺序 | **按索引顺序**，无排序：`scope_for_depth` 中 `resource_active[i]=true; resource_ids[i]=*id` 按输入枚举顺序填入前 N 槽 | `native.rs:810-813` |
| 是否要求排序 | **不要求、不执行排序**（顺序即语义） | `native.rs:383-390,810-813` |
| 是否允许重复项 | 电路层无去重/重复检查；两个 active 槽可携带相同 `resource_id`（语义上为两次占用） | `native.rs:383-390`（无 dedup 逻辑） |
| 无效/未激活槽位 | `resource_active[i]=false` 的槽位仍进入 Poseidon 链（值 0/未用 id），`resource_count` 另行统计 active 数进入 final | `native.rs:383-396` |
| bitset ↔ 资源数组对应 | `bool_mask`：`value += 1<<i`（低位在 i=0），op/target/role bitset 各有固定 universe 大小；`resource_active` 是独立的 8 位布尔数组（非单 bitset） | `native.rs:360-366,77-84` |
| `blinding` Fr 编码 | `Scalar`（arkworks Fr），由 `nonce()` 生成；进入最终 Poseidon 输入 | `native.rs:83,814,423` |
| Poseidon 输入顺序 | 见上（DOMAIN_SCOPE → SCHEMA → op → target → resource → role → blinding）；resource 链为 INIT → 8×(STEP:acc,active,id) → FINAL(acc,count,capacity) | `native.rs:377-425` |

#### 5.4.2 Runtime 规范化规则（R1，PROPOSED / 部分 UNRESOLVED）

- `scope_id` **不进入** `DST_SCOPE` 前像（§5.1 R1 原则）；它只作为查找/匹配键。
- Runtime canonical encoding 必须表达与 C1 **相同的 6 字段内容**：`op_bits`、`target_bits`、
  `role_bits`、`resource_active`、`resource_ids`、`blinding`。D3 首轮「3 字段 + 按 Fr 排序去重
  `resource_ids`」的提议**与 C1 冻结语义冲突**——C1 是按原始索引顺序、不排序、不去重、未激活
  槽位也进入承诺。R1 **撤销**该排序去重提议，改为：
  - `resource_active`：**按原始索引**的 8 位布尔序列（i=0..7），位 i 对应 `resource_ids[i]`；
    未使用槽位保留 `active=false` 与其槽位原值（不得省略、不得重排）；
  - `resource_ids`：按原始索引顺序编码 8 个槽位，32B 大端 Fr，`< r` 校验；**不排序、不去重**
    （排序会改变 C1 输入语义）；
  - `op_bits`/`target_bits`/`role_bits`：按 C1 universe 大小（2/3/2）的固定顺序布尔序列；
  - `blinding`：32B 大端 Fr，`< r`，非规范编码拒绝；
  - 字段缺失 → 拒绝，不填充默认值；ID 类字符串 UTF-8 原始字节（不做 NFC/NFD）。
- **`SCOPE_CANONICAL_ORDER = UNRESOLVED`**：当前**无法证明** Runtime 的 TLV 字段顺序与 C1 的
  Poseidon 输入顺序「等价」（二者是不同承诺体系：XMD/hash-to-field vs Poseidon，本就不要求
  承诺值相等；此处 UNRESOLVED 指的是「两份编码是否对应同一份规范化 Scope 数据」的字节级
  映射）。必须建立共享 exporter 与跨语言固定向量后才能确认；在此之前不得声称排序后即可等价。
- **不得**为方便 Runtime 编码而擅自改变 C1 的 Poseidon 输入语义（任务 §7 特别约束）。
- 两套编码必须共享**同一份规范化 Scope 数据源**（同一 exporter），否则双承诺无法关联（C3）。

#### 5.4.3 双承诺关系（R1，PROPOSED）

```
C1:      Poseidon(6-field Scope)                  —— 电路约束侧
Runtime: hash_to_field(canonical_scope_encoding_without_scope_id, DST_SCOPE)  —— Host/Runtime 绑定侧
```

- 两种承诺职责不同、数值不要求相等；不得假设 Poseidon == XMD。
- 前提：**同一份已验证的规范化 Scope 数据**（6 字段，经 O9 Root 验证 + §5.2 权威源）
  分别喂给 C1 Poseidon 与 Runtime XMD。当前**没有共享 exporter** → 标记
  `IMPLEMENTATION_REQUIRED`，**不得声称已完成跨语言等价性验证**。
- `DST_SCOPE`：`UNRESOLVED`（名称/长度待冻结；契约 §9.4 未列独立 scope DST）。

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
  scope_id_semantics: 受信 lookup/reference identifier，非 Scope 内容，MUST NOT 进入 DST_SCOPE
                      内容承诺前像（R1）；用于 Root 查找/精确匹配/多义缺失拒绝/配置一致性（VERIFIED 契约 §14.2）
  c1_scope_actual: 6 字段 op_bits[2]/target_bits[3]/role_bits[2]/resource_active[8]/resource_ids[8]/
                   blinding（VERIFIED，R1 修正 D3 首轮的 3 字段记录）；resource 按原始索引顺序、
                   不排序不去重、未激活槽位也进承诺；bool_mask 低位在前（native.rs:360-425）
  scope_canonical_encoding: Runtime TLV 按原始索引表达同 6 字段（R1 撤销"排序去重"提议）；
                            32B 大端 Fr、< r；scope_id 不进前像（PROPOSED）；
                            SCOPE_CANONICAL_ORDER = UNRESOLVED（跨语言字节映射未证）
  circuit_commitment: C1 Poseidon scope_commit_native，电路约束侧（VERIFIED）；不改 C1 输入语义
  runtime_commitment: Fr(DST_SCOPE, canonical_scope_encoding_without_scope_id)，32B 大端 Fr，Host 绑定侧（PROPOSED）
  relationship: 同一规范化 Scope 数据的两种不同承诺，职责分离；数值不相等，不假设 Poseidon==XMD；
                共享 exporter 当前不存在 → IMPLEMENTATION_REQUIRED（PROPOSED）
  grant_extension_required: 否 — 推荐方案 A，不扩展 Grant v2
  remaining_blockers: Trusted Call Context Provider；DST_SCOPE 冻结；跨语言固定向量；
                      Runtime↔C1 同 Scope 数据源 exporter；SCOPE_CANONICAL_ORDER 字节级映射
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
| O3 | VERIFIED 计数/三态/lease_id 字段；Snapshot 签发主体 PROPOSED | 14 字段 schema/编码 PROPOSED；DST UNRESOLVED | 签名/当前性/读取一致性 PROPOSED；信任根 UNRESOLVED；多实例锚点 DEPLOYMENT_PRECONDITION | 需 signer/信任根/共享锚点/freshness 实现 | PROPOSED（部分 UNRESOLVED） |
| O10 | VERIFIED Root Scope 权威 + Grant 无内容 + C1 六字段语义；Provider UNRESOLVED | scope_id 不进承诺 PROPOSED；编码字节映射 UNRESOLVED；DST_SCOPE UNRESOLVED | 双承诺 PROPOSED；同数据源 exporter 未建 | 需 Provider + exporter + 向量 + 字节映射 | PROPOSED（部分 UNRESOLVED） |
| AUTH-C2-REG | UNRESOLVED（无 Registry/信任根） | record PROPOSED | 错误语义 VERIFIED 契约；Registry 验证 UNRESOLVED | 需 Registry + 信任根 + 密钥治理 | UNRESOLVED（方案 PROPOSED） |
| Lifecycle | VERIFIED 契约状态机/幂等 | 状态字段 VERIFIED；`lifecycle_id` 持久化 IMPLEMENTATION_REQUIRED | call_commit 比较 VERIFIED；Producer 未建 | 需 call_commit Producer + 持久化 | VERIFIED 契约 / PROPOSED 实现 |

**D3 首轮状态**：`PARTIALLY_DECIDED_WITH_EXPLICIT_BLOCKERS`（见 §0 理由，保留历史记录）。

**D3-R1 状态**：`READY_FOR_INDEPENDENT_REVIEW`——四项边界（§12）已给出明确结论或具体阻塞，
O9/AUTH-C2-REG/Cross-field/Lifecycle 原决策未变；等待独立审查，不自动进入实现。
仍存在的证据阻塞（信任根/Registry/DST/向量/共享锚点/exporter）按 §9 显式列出，
不把 PROPOSED 写成 VERIFIED。

### 8.1 后续实现依赖图

区分真正前置依赖与可并行项（非机械串行）：

```
                    ┌──────────────────────── 可并行前置（无相互依赖）────────────────────────┐
                    │                                                                        │
         [A] O9 Verified Root Projection          [B0] Snapshot Signer/信任根冻结             │
             (DST_RESOURCE + bridge + 向量)             (AUTH-C2-REG 的信任模型输入)          │
                    │                                        │                              │
                    │                            [B] O3 Certified Allocation Snapshot        │
                    │                    (14 字段 schema + lease_id 绑定 + 单事务读取一致性    │
                    │                     + 请求级 nonce + (coordinator_id,lease_id) 共享锚点) │
                    │                                        │                              │
                    └──────────────┬─────────────────────────┘                              │
                                   │                                                        │
                                   ▼                                                        │
                        [C] O10 Scope Resolution                                             │
                        (scope_id 不进承诺；C1 六字段按原始索引；需 Trusted Call Context       │
                         Provider + 共享 exporter — 阻塞；SCOPE_CANONICAL_ORDER UNRESOLVED)    │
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
| BLK-09（R1） | 单 Lease Snapshot 签发 API 与按 `lease_id` 一致性读取路径不存在；`lease_id` 与 Grant 比对能力 `IMPLEMENTATION_REQUIRED` | O3（§4.2a） | 冻结 Snapshot 签发接口与 `lease_id` 精确比较/拒绝语义 |
| BLK-10（R1） | 状态级单调锚点 `(coordinator_id, lease_id)` 存储不存在；多 Runtime 实例共享锚点的部署前提未满足 | O3（§4.5 B5-S） | 确定共享锚点存储与其串行单调更新；无共享锚点则 `SNAPSHOT_CURRENTNESS = NOT_ESTABLISHED` |
| BLK-11（R1） | Snapshot 读取一致性（`BEGIN IMMEDIATE` 单事务读取 + 签名）未实现；Coordinator 缓存当前性策略未定 | O3（§4.5 B5-C） | 冻结「禁止缓存/异步快照用于当前性」并实现单事务读取 |
| BLK-12（R1） | `SCOPE_CANONICAL_ORDER = UNRESOLVED`：C1 六字段 Poseidon 输入与 Runtime XMD 编码的字节级映射未证；共享 exporter 不存在 | O10（§5.4） | 建立 C1↔Runtime 共享 Scope exporter 与跨语言固定向量；不得排序去重改变 C1 语义 |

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

---

## 12. D3-R1 Revision Notes（四项有界修正）

> 本轮基于 D3 首轮独立审查，只处理四项边界问题；不重新设计 O9 / AUTH-C2-REG /
> Cross-field / Lifecycle，不进入 D4 或任何实现。所有修正保留准确证据标签。

| # | 修正项 | D3 首轮问题 | R1 修订 | 章节 | 证据标签 |
|---|---|---|---|---|---|
| 1 | O3 Snapshot 绑定 `lease_id` | 有 `lease_used_count`/`lease_reserved_amount` 但无所属 Lease 标识，无法与已验证 Grant 绑定 | Snapshot 增至 **14 字段**，新增 `lease_id`（Coordinator `leases.lease_id` + Grant `lease_id` 同源）；进入 canonical encoding/commitment/签名；Runtime 与 Grant 精确比对，mismatch/missing/unknown → fail closed；单 Lease 范围 | §4.1、§4.2a、§4.3 | 字段 VERIFIED；绑定规则 PROPOSED；能力 IMPLEMENTATION_REQUIRED |
| 2 | O3 版本锚点作用域 | `accepted_snapshot_version` 仅存 `Lifecycle(operation_id)`，无法防跨 operation 回滚 | 拆为 **request-level**（一次性 nonce + operation_id 签名防跨请求重放）与 **state-level**（单调锚点作用域 `(coordinator_id, lease_id)`，存 Coordinator 权威侧、串行更新、多实例共享；`scope_id` 不参与索引）；锚点与 Lifecycle 不同事务，不假设跨库原子性 | §4.5 B5-R / B5-S | PROPOSED + 部署前提；无共享锚点则 `SNAPSHOT_CURRENTNESS = NOT_ESTABLISHED` |
| 3 | O3 读取一致性与 nonce 签名 | nonce 绑定只证明请求匹配，未规定一致读取状态 | 新增单 `BEGIN IMMEDIATE` 写事务内读全部字段 + 比较/更新锚点 + 签名（字段来自同一 DB 快照）；禁缓存/异步快照用于当前性；明确签名覆盖 `nonce‖operation_id‖lease_id‖version‖canonical_snapshot_bytes` 与错误语义；不夸大当前性 | §4.5 B5-C | SQLite 行为 VERIFIED；协议 PROPOSED；当前性前提明确 |
| 4 | O10 `scope_id` 边界与共享规范化 | 首轮把 `scope_id` 既当引用键又写入内容承诺前像；且 Scope 误记为 3 字段、"排序去重"与 C1 冲突 | `scope_id` **不进入** `DST_SCOPE` 内容承诺（只做查找/匹配）；核实 C1 实际 **6 字段**与按原始索引、不排序、不去重、未激活槽位进承诺的 Poseidon 语义；撤销"排序去重"提议；双承诺共享同一规范化数据前提明确；`SCOPE_CANONICAL_ORDER = UNRESOLVED` | §5.1、§5.4.1–5.4.3 | C1 语义 VERIFIED；规范化规则 PROPOSED；字节映射 UNRESOLVED |

**R1 最终状态**：四项边界均已给出明确结论或具体阻塞，无一项把 PROPOSED 写成 VERIFIED；
`SCOPE_CANONICAL_ORDER` 与 `SNAPSHOT_CURRENTNESS`（无共享锚点时）显式标记 UNRESOLVED。
目标状态 `READY_FOR_INDEPENDENT_REVIEW`（等待独立审查，不自动进入实现）。
