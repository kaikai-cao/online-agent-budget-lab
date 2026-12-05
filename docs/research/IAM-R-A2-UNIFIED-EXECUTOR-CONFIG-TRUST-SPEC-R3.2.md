# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2

**统一 Executor 配置信任协议规范（R3.2 定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_INDEPENDENT_REVIEW`
- **性质**：纯协议级设计修订；新增文档一份，不修改任何源码、测试、R3/R3.1 规范或独立审查报告。
- **上游裁决**：`docs/research/IAM-R-A2-R3-1-INDEPENDENT-DESIGN-REVIEW.md`（Blob `4a98ed14ff8249636eb27c9078b9a0885c755219`，裁决 `REJECTED`）§10 前置条件 C7-A / C7-B / C8 / C9 / C10。
- **修订对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.1.md`（Blob `6b4f372a9c620ce93dce3c8a80a241ffdb955932`，1204 行）。R3.1 的 `REJECTED` 结论保持不变；本文件不覆盖、不重置 R3.1。
- **仓库基线**：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，HEAD `bed3df532bfdee89875e049666635c040d0424bc`，parent `1525b8ef6d835107a7e8416198327e6197a08191`。
- **R-A2 历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有源码行号均对应此固定提交，源码经 `git show 305a7d6:<path>` 读取，未用当前 HEAD 替代）。
- **证据等级**：`SRC` 仓库源码实际机制 / `TEST` 测试源码断言 / `TEST-RUN` 本轮实际运行（**本轮无**）/ `ARCH` 协议设计与架构推论 / `UNKNOWN` 缺证据 / `TODO` 未来实现 / `DEPLOY-UNKNOWN` 生产部署情况未证实。

> **边界声明（先行）**：本文件是设计协议，不是实现，不是形式化证明，不是审查通过。完成本文件仅表示可进入下一轮独立设计审查。**不**代表 R3.2 已通过独立审查，**不**代表 H1′/H2 `DESIGN_HOLD` 已解除，**不**代表协议已实现或达到生产安全。

---

## 0. Executive Summary

### 0.1 本轮五项核心修订结论（先给裁决）

| 审查发现 | R3.1 缺陷（根因） | R3.2 修订 | 修订后诚实状态 |
|---|---|---|---|
| **C7-A** | `COMMITTED(c)` 依赖 `effective_min`，而 `effective_min` 又从 `committed_records` 派生，形成自指不动点；§17.2 与 §17.4 谓词集互斥 | 用**独立单调锚点 `min_base`** + **严格序号前序摘要链**做确定扫描；`effective_min` 只在扫描结束后单向派生，绝不参与判据；历史合法性（`HISTORICALLY_VALID`）与当前授权（`CURRENTLY_AUTHORIZED`）分离 | 算法层 `ESTABLISHED`（`ARCH`）；不可区分的删除/分叉进入 `RECOVERY_REQUIRED` |
| **C7-B** | 提交判据（恢复时验证）不是首次服务的 precondition；"服务过 v2 → 掉电 → 回退 v1"无法检测；intent log 排除在判据外 | 定义 `PREPARED→COMMIT_PENDING→COMMITTED→ACTIVATING→ACTIVE` 状态机与唯一 Commit Point；引入 `served_watermark` 单调服务水印与"首次副作用前置条件"；把持久性拆成 `P0–P4` 等级并分层承诺 | 承诺模型内 `ESTABLISHED`（`ARCH`）；断电/快照/恶意管理员场景 `NOT_ESTABLISHED`，须外部单调见证 |
| **C8** | 默认方案 C 把 P3 重新定义为"仅执行端不放行"，Service 单边 `IS_SERVING=true`；§18.2 与 §18.5 互斥；租约依赖未定义密钥 | 保留原始 P3 定义不降级；新增独立的**系统级服务门控**（Service 与 Executor 双端都查）；把"实时对端 ACTIVE"改为"共同激活决定文档的持续有效性"；明确租约只能提供有界陈旧性 | **原始 P3 保留 `NOT_ESTABLISHED`**；引入可证明的弱化性质 `P3′`（共同决定门控），明确 `P3′ ≠ P3` |
| **C9** | §19.4 "DENY 优先 = Windows AccessCheck 语义"是错误全局概括；`DaclView` 合并同 SID ACE 丢失顺序却声称顺序语义 | 依据 MS-DTYP 2.5.3.2 更正为**按序求值 + RemainingAccess 位清除**；只在 canonical ordering 前提下形状模型才与 AccessCheck 对齐；`DaclView` 不具备顺序能力，L1 不声称 L2/L3；R1-r 保留 | L1 `ARCH`/`TEST`；L2/L3 `UNKNOWN`（无真实 Windows 多账户实测） |
| **C10** | Service/Executor 通道密钥、激活主体 `decided_by`、外部单调主体未定义；主体矩阵不穷尽 | 给出完整信任根 Schema（18 字段）+ 密钥生命周期 + 13 类主体能力矩阵 + 13 类失陷后果/检测/恢复 | 字段与主体定义 `ARCH`；信任根实际安装与保护 `DEPLOY-UNKNOWN` |

### 0.2 最高优先级判断（对应用户三个强调点）

1. **C7-B 优先**：协议现在规定——**不可逆业务副作用只允许在 `COMMITTED` 且该提交的持久性达到承诺等级、且 `served_watermark` 已同步推进之后发生**。任何"已服务但不可恢复验证"的状态在恢复时被检测为 `RECOVERY_REQUIRED`，绝不回退旧版本。若承诺模型不覆盖该故障（断电/快照/恶意管理员），则协议要求 fail closed，而不是事后掩盖。
2. **C8 不掩盖 P3**：短期租约只能证明"某个时间窗口内双方曾共同确认"，**不能**证明"对端此刻实时 ACTIVE"。在异步网络分区 + 非原子跨进程切换下，原始 P3 的强实时语义**无法被证明**，本规范保留 `NOT_ESTABLISHED`，并把可实现的门控名义明确命名为 `P3′`，绝不把 `P3′` 包装成 `P3`。
3. **仍是设计阶段**：本规范不含实现代码，不改生产装配；所有安全保证为 `ARCH`，实测为 `UNKNOWN`/`TODO`。

### 0.3 审查发现 → 修订位置映射表（内部问题映射表，任务包 §3 要求）

| 审查发现 | R3.1 位置 | 根本问题 | R3.2 修订位置 | 验收方式 |
|---|---|---|---|---|
| C7-A | §17.2 / §17.4 / §6.2 | 恢复判据循环定义；谓词集互斥；"找最大版本"隐含可取孤立记录 | §7（记录格式）、§8（确定性扫描算法）、§8.6（合法 vs 授权） | 算法与状态转移审查：验证 `effective_min` 不出现在任何扫描判据中；逐条对照 §8.5 异常表 |
| C7-B | §17.1–§17.3 / §7.5 / §18 | 提交判据非首次服务 precondition；掉电可回退；intent log 非判据 | §9（Commit Point、状态机、持久性等级、故障矩阵、方案比较）、§15（重放与恢复） | 故障时序与持久性分析：§17 时序 T1–T12 逐条验证首次副作用前置条件 |
| C8 | §18.2 / §18.4 / §18.5 / §7.6 | 方案 C 放弃 P3；双端定义互斥；租约密钥未定义；Service 无系统级门控 | §10（共同激活协议）、§11（系统级门控）、§12（租约与分区）、§16（P3/P3′） | 双端状态机与分区分析：§12 租约七问、§12.4 TOCTOU、§16 P3 论证 |
| C9 | §19.4 / §9.4 | "DENY 全局优先 = AccessCheck"错误；`DaclView` 无顺序却声称顺序语义；owner/NULL DACL 语义不实 | §13（三层判定、AccessCheck 按序求值、canonical ordering、DaclView 局限、逐项 ACE 表） | 权威语义核查：对照 MS-DTYP 2.5.3.2 与三份 Microsoft 文档；L2/L3 保持 `UNKNOWN` |
| C10 | §5.2 / §18.4 / §20 / §7.2 | 通道密钥、`decided_by`、外部见证主体缺失；主体矩阵不穷尽 | §5（信任根 Schema 18 字段）、§14（身份/密钥生命周期/13 类主体/13 类失陷） | 信任根与攻击者模型审查：§5.2 字段来源表、§14.3 能力矩阵、§14.4 失陷表 |

---

## 1. Scope and Non-goals

### 1.1 范围内

- 配置快照规范化与摘要绑定规则（§6）。
- Commit Record 字段与确定性恢复扫描算法（§7、§8）。
- Commit Point、状态机、持久性承诺等级与首次副作用准入（§9）。
- Service/Executor 双端共同激活协议与系统级服务门控（§10、§11）。
- 租约、网络分区、TOCTOU 的协议级分析（§12）。
- Windows DACL / AccessCheck 语义与三层判定边界（§13）。
- 信任根 Schema、密钥生命周期、主体能力矩阵与失陷分析（§5、§14）。
- P1–P6 重新论证、12+ 故障时序、差异表、未决问题、实现前置条件、审查检查点（§16、§17、§18–§22）。

### 1.2 范围外（明确不推进）

| 范围外项 | 状态 |
|---|---|
| 任何 `src/` / `tests/` 修改、生产装配、IPC 改动 | 禁止；本阶段唯一新增文件为本文档 |
| 硬件单调计数器 / 外部见证服务的具体实现 | `TODO` / `UNKNOWN`；仅定义协议接口与依赖条件 |
| 真实 Windows 多账户 AccessCheck 实测 | `UNKNOWN`；本轮无 `TEST-RUN` |
| 形式化验证 / 可证明安全 | 未做；`ARCH` 仅表示协议推论 |
| 解除 H1′/H2、进入 R-B/R-C、宣称生产安全 | 明确不宣称 |

---

## 2. Security Goals（P1–P6 原始定义，不降级）

下表保留 R3/R3.1 的原始安全目标语义。R3.2 不得通过修改定义使难以实现的目标"看起来实现"。

| 编号 | 原始目标（逐字保留语义） | R3.1 状态 | R3.2 处理 |
|---|---|---|---|
| P1 | 已提交配置版本不可回退 | `NOT_ESTABLISHED` | 承诺模型内建立，超出模型 `NOT_ESTABLISHED`（§16.1） |
| P2 | 每个实际使用的配置实例绑定同一共同激活决定 | `CONDITIONALLY_SUPPORTED` | 提升为共同决定文档绑定（§16.2） |
| P3 | **单边 ACTIVE 不放行系统业务服务** | `NOT_ESTABLISHED` | **定义不降级**；强实时语义保留 `NOT_ESTABLISHED`，另立 `P3′`（§16.3） |
| P4 | 激活决定不可重放 | `CONDITIONALLY_SUPPORTED` | 严格序号 + 前序摘要链后建立（§16.4） |
| P5 | 未知密钥、未知版本 fail closed | `PROVED_BY_PROTOCOL` | 协议层成立，实现 `TODO`（§16.5） |
| P6 | 恢复不会重放历史业务请求 | `NOT_ESTABLISHED` | 依赖 `served_watermark` 与幂等约束；协议层建立（§16.6） |

---

## 3. Threat Model（概要；详见 §14）

### 3.1 固定源码事实（基线 `305a7d6`，`SRC`）

以下为本轮重新从固定基线读取并核对的事实，作为协议设计的事实底座：

| 符号 / 位置 | 事实 | 等级 |
|---|---|---|
| `canonical.py:13` `canonical_json_bytes` | `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`，类型/值错误抛 `ValueError` | `SRC` |
| `canonical.py:26` `sha256_hex` / `:30` `digest` | `digest = "sha256:" + sha256_hex(value)`；`is_sha256` 校验 71 字符与十六进制 | `SRC` |
| `canonical.py:80` `verify_signature` | Ed25519 `key.verify(b64decode(sig), canonical_json_bytes(payload))`，失败抛 `ValueError`；**这是验签函数，不是 digest 原语**（R3.1 已更正，本轮复核无误） | `SRC` |
| `journal_fileacl.py:149-163` `DaclView` | `allow`/`deny` 为「SID → 所有匹配 ACE mask 的 OR」；`unparsed` 记录无法解释的 ACE 类型；注释明确不保留 ACE 顺序 | `SRC` |
| `journal_fileacl.py` `read_dacl` | NULL DACL 表示为 `{"S-1-1-0": GENERIC_ALL}`；逐 ACE 读 `AceType`，仅处理 ALLOW/DENIED，OR 合并；**丢弃 owner，不检查 PROTECTED_DACL** | `SRC` |
| `journal_fileacl.py:274-395` `dacl_problems` | 规则 1 = `allowed_sids` 至少一个非零 allow ACE（**不是 Read 覆盖**）；规则 2 allowlist；规则 3 forbidden；规则 4 DENY 主体/强度；规则 5 unparsed 失败 | `SRC` |
| `journal_identity.py:558` `from_config_file` | 参数 `service_sid`, `allowed_sids`, `forbidden_write_sids`；**不传 `forbidden_read_sids`**；`:666` 要求 `allowed_sids == (service_sid,)`；返回 `cls.for_production(dict(raw))` | `SRC` |
| `journal_identity.py:701` `resolve` | OS Token SID 严格完整 SID 校验 + provider 类型/via 校验，未映射 fail closed | `SRC` |
| `journal.py:36-43` | 源码注释明确："separate file + separate key" 仅组件隔离；**不证明抗回滚**；真正 B2 抗回滚需独立信任域，是部署要求 | `SRC` |
| `journal.py:221/230-244` `AuthorityJournal` | 注入**单一** `verify_key`，无密钥历史/状态机制 | `SRC` |
| `journal_service.py:306/346` | `_get_entries_from` 验签后 `_require_entry_owner` 做归属检查，异属整次 `READ_FORBIDDEN` | `SRC` |

### 3.2 与本轮相关的不可证明边界（先声明，后文展开）

- 本机软件无法抵抗：OS/Administrators/SYSTEM 失陷、整机快照回滚、恶意管理员回滚（§14.4）。
- 本机文件 API 成功返回（`write`/`flush`/rename/SQLite commit）**不等于**掉电持久性保证（§9.3）。
- `DaclView` 的形状检查不等于 Windows AccessCheck，更不等于真实账户访问（§13）。
- 以上边界不以"设计文档完成"而改变。

---

## 4. Evidence Discipline（证据与论证纪律，全文强制）

1. `SRC` 只用于 §3.1 表中经本轮 `git show 305a7d6` 实际读取的符号；不得把设计对象（commit record、信任根、水印）写成 `SRC`。
2. 本轮未运行测试，全文无 `TEST-RUN`；`TEST` 仅指测试源码中的断言存在。
3. `ARCH` 表示协议设计推论，不是实现，不是形式化证明。
4. `UNKNOWN` 用于缺少证据的事实（Windows 行为、掉电持久性、TPM/外部服务实际能力）。
5. `TODO` 用于未来实现/验证工作。
6. `DEPLOY-UNKNOWN` 用于生产部署情况。
7. 禁止将：API 成功写成掉电持久；Executor 最终拒绝写成 Service 系统级门控；租约有效写成对端实时 ACTIVE；R3.2 文档完成写成协议通过审查；`P3′` 写成 `P3`。
8. Windows 语义引用以 Microsoft 官方文档为准（§13.2 给出来源）；密码学/TPM/单调机制不确定的标 `UNKNOWN`，不编造参考文献。

---

## 5. Trust Root Schema（C10 核心）

### 5.1 设计原则

信任根是**本机验证的起点**，由 ADMIN 在可信环境带外安装，Executor 只读。它自身不证明新鲜，其完整性是外部信任前提（`ARCH` + `DEPLOY-UNKNOWN`）。信任根中**不存放可变运行时状态**（runtime 状态在 commit record 与水印中）。

### 5.2 完整信任根字段（18 字段，`DESIGN_REQUIRED` / `TODO`）

| # | 字段 | 权威来源 | 签名主体 | 验证主体 | 用途 |
|---|---|---|---|---|---|
| 1 | `schema` | 规范 | ADMIN（安装） | Executor/Service 加载器 | 版本消歧 |
| 2 | `deployment_id` | ADMIN 带外生成 | ADMIN | 双端比对 | 部署实例标识；完整重部署才更换 |
| 3 | `min_base` | ADMIN 带外安装（单调只升） | ADMIN | 双端比对 | **独立初始单调锚点**（§8 消除循环的关键，不依赖任何 commit） |
| 4 | `decided_by` | 共同激活决定者标识 | ADMIN（安装时登记） | 双端 | 激活决定主体身份 |
| 5 | `key_id` | ADMIN 分配 | ADMIN | 双端按 id 取公钥 | 签名密钥索引（声明不授权） |
| 6 | `service_identity` | ADMIN 带外登记 | ADMIN | 双端 | Service 进程身份（SID / 公钥标识） |
| 7 | `service_pubkey_id` | ADMIN 分配 | ADMIN | 双端 | Service 通道公钥索引 |
| 8 | `executor_identity` | ADMIN 带外登记 | ADMIN | 双端 | Executor 进程身份 |
| 9 | `executor_pubkey_id` | ADMIN 分配 | ADMIN | 双端 | Executor 通道公钥索引 |
| 10 | `service_config_digest` | 清单（当前生效） | ADMIN（清单签名） | Service 加载器 | Service 实际配置摘要基准 |
| 11 | `executor_config_digest` | 清单（当前生效） | ADMIN（清单签名） | Executor 加载器 | Executor 实际配置摘要基准 |
| 12 | `joint_decision_digest` | 共同激活决定文档 | `decided_by` | 双端 | 共同激活决定摘要 |
| 13 | `epoch` | 共同激活决定者 | `decided_by` | 双端 | 激活纪元 |
| 14 | `sequence` | Commit Record | 激活主体 | 双端 | 严格提交序号 |
| 15 | `not_before` / `expiry` | `decided_by` 签发 | `decided_by` | 双端 | 决定有效期（不信任对端墙上时钟，§12） |
| 16 | `revocation_epoch` | ADMIN / 决定者 | ADMIN | 双端 | 撤销起点纪元 |
| 17 | `commit_record_digest` / `external_witness_id` | Commit Record / 见证服务 | 激活主体 / 见证服务 | 双端 | 当前提交绑定 / 外部单调见证标识（如采用） |
| 18 | `activation_id` | 激活主体（决定文档/commit） | `decided_by` / 激活主体 | 双端 | 当前激活序号；与 `sequence` 分离（`sequence` 是提交序号，`activation_id` 是激活序号），deployment 内严格单调不复用 |

> 字段 2–3 由 ADMIN 带外安装，是外部信任前提；字段 6–9 补齐 R3.1 §5.2 缺失的双向通道身份与公钥（`ARCH`）；字段 12–18 支撑 §10–§12 的共同激活与租约。`activation_id` 在此显式列为信任根/决定上下文字段，与 §7.1 commit record 的 `activation_id` 为同一语义值。

### 5.3 信任根失效与回滚

- 未知 `key_id`、验签失败、`state ∈ {REVOKED, COMPROMISED}`、`deployment_id` 不符 → fail closed（§16.5）。
- 信任根自身被回滚（旧根 + 旧签名）→ 本机方案不可检测（`UNKNOWN`），只能靠外部单调见证或带外核对；不声称可防（§14.4）。
- 信任根降级（更低 `min_base`）必须被拒绝：加载时要求新根 `min_base >= persisted_min_base_seen`，后者来自已持久化且验证过的历史（`ARCH`；若同域被回滚仍不可检测）。

---

## 6. Configuration Snapshot and Canonicalization

### 6.1 规范化的唯一原语

- 所有参与摘要/签名的对象必须使用 `canonical_json_bytes`（`canonical.py:13`，`SRC`）。
- 摘要使用 `digest`（`canonical.py:30`，`SRC`），形如 `sha256:<hex>`；验签使用 `verify_signature`（`canonical.py:80`，`SRC`）。
- 禁止对不同对象使用不同序列化顺序；禁止"验 A 的摘要、用 B 的内容"（§11.3 不可变快照）。

### 6.2 配置快照定义

```
config_snapshot = {
  schema, deployment_id, config_version,
  service_config_digest,    # sha256(canonical(service_config_body))
  executor_config_digest,   # sha256(canonical(executor_config_body))
  manifest_digest,          # sha256(canonical(manifest_without_signature))
  source_activation_id,
  loaded_at_epoch
}
```

- 摘要计算与内容使用必须是**同一份不可变内存快照**（R3.1 §18.3 保留，移入本规范）。
- 配置实例携带 `source_activation_id`，`LOCAL_CONFIG_VALID` 要求它等于当前生效 commit 的 `activation_id`。

---

## 7. Commit Record Format（C7-A 基础）

### 7.1 严格字段（每条 commit record 必备）

| 字段 | 含义 | 来源 |
|---|---|---|
| `schema` | 记录格式版本 | 规范 |
| `deployment_id` | 所属部署 | 信任根 |
| `strict_sequence` | **严格序号，从 1 开始逐条 +1，不得跳跃或重复** | 激活主体 |
| `previous_record_digest` | 前一条记录的 `record_digest`；第 1 条为 `GENESIS_DIGEST(deployment_id, min_base)` | 计算得出 |
| `record_digest` | `digest(canonical(record_without_signature_and_record_digest))` | 计算得出 |
| `activation_id` | 激活序号，deployment 内严格单调、不复用 | 激活主体 |
| `config_version` | 配置版本，deployment 内单调不降 | ADMIN（清单） |
| `service_config_digest` | Service 实际配置摘要 | 清单 |
| `executor_config_digest` | Executor 实际配置摘要 | 清单 |
| `manifest_digest` | 清单摘要 | 清单 |
| `joint_decision_digest` | 双端共同激活决定摘要 | 决定文档 |
| `decided_by` | 激活/决定主体 | 决定文档 |
| `commit_evidence` | 提交证据（见下） | 持久化层 / 见证服务 |
| `commit_evidence_result` | 提交证据验证结果（`VALID` / `INVALID` / `UNKNOWN`） | 加载器 |
| `signature_b64` | 激活主体签名（覆盖除自身外全部字段） | 激活主体 |

### 7.2 提交证据 `commit_evidence`

```
commit_evidence = {
  durability_level,          # 声称达到的持久性等级 P0/P1/P2/P3/P4（§9.3）
  file_flush_ok,             # FlushFileBuffers(file) 返回成功（不等于掉电持久，§9.3）
  dir_flush_ok,              # 目录句柄 FlushFileBuffers 返回（Windows 语义 UNKNOWN）
  external_witness_ack,      # 外部单调见证确认（如采用；否则 ABSENT）
  witness_counter_value,     # 见证单调计数值（如采用）
  observed_at                # 观察时间（仅日志，不作为新鲜性判据）
}
```

- `commit_evidence_result = VALID` 需要：签名覆盖该 evidence、声明的 `durability_level` 与本地能力/见证状态一致、见证 ack（若该等级要求）可验证。
- 没有可信提交证据的记录 → `INVALID`/`UNKNOWN` → 不入有效前缀，`RECOVERY_REQUIRED`（§8.5）。

### 7.3 前序链与创世摘要

```
GENESIS_DIGEST = digest({
  "deployment_id": trust_root.deployment_id,
  "min_base": trust_root.min_base,
  "schema": COMMIT_RECORD_SCHEMA
})
```

- 第 1 条记录的 `previous_record_digest` 必须等于 `GENESIS_DIGEST`。
- 链把「锚点」与「提交序列」绑定：攻击者删除/插入中间记录会破坏 `previous_record_digest` 链，除非同时重签全部后继（落入签名主体失陷边界，§14.4）。

---

## 8. Deterministic Recovery Algorithm（C7-A 核心）

### 8.1 循环的形式化消除

R3.1 的循环（审查报告 §3.1）：

```
COMMITTED(c) := … ∧ version_ge_min(c.config_version)   ← 依赖 effective_min
effective_min := max(min_base, max(c.config_version for c in committed_records))
committed_records := {c : COMMITTED(c)}                ← 回到自身
```

R3.2 的单向依赖链：

```
min_base (独立锚点，来自信任根，ADMIN 带外)
    ↓ 只作为下界，不来自 committed_records
扫描判据（严格序号 + 前序摘要链 + 签名 + 摘要 + evidence）  ← 不使用 effective_min
    ↓ 确定
valid_prefix（连续有效前缀）
    ↓ 单向派生
effective_min = max(min_base, max(config_version in valid_prefix))
```

**硬规则**：`effective_min` 不得出现在 §8.4 扫描判据的任何一步；`config_version >= min_base` 使用独立锚点，绝不使用 `effective_min`。这条规则是消除循环的唯一充分条件，独立审查应首先验证它。

### 8.2 恢复扫描伪代码（完整、确定、可实现）

```python
def recover(trust_root, commit_dir, served_watermark):
    # ---- 阶段 0：信任根前置检查（外部信任前提） ----
    if not trust_root_schema_ok(trust_root):        return RECOVERY_REQUIRED("TRUST_ROOT_SCHEMA")
    if not trust_root_signature_ok(trust_root):     return RECOVERY_REQUIRED("TRUST_ROOT_SIG")
    if trust_root.state in {"REVOKED", "COMPROMISED"}: return RECOVERY_REQUIRED("TRUST_ROOT_STATE")
    if served_watermark.deployment_id != trust_root.deployment_id:
        return RECOVERY_REQUIRED("WATERMARK_DEPLOYMENT_MISMATCH")

    # ---- 阶段 1：收集与排序（只读正式路径，忽略 .tmp） ----
    files = [f for f in list_files(commit_dir) if is_final_path(f) and not is_tmp(f)]
    records = []
    for f in files:
        r = parse_canonical(f)                       # 解析失败不跳过，记入待报告
        records.append((f, r))
    records.sort(key=lambda fr: fr[1].strict_sequence if parseable(fr[1]) else -1)

    # ---- 阶段 2：从创世开始逐条验证连续前缀 ----
    valid_prefix = []
    expected_seq = 1
    prev_digest = GENESIS_DIGEST(trust_root)
    last_activation = 0
    last_config_version = trust_root.min_base - 1
    seen_activation = set()
    seen_sequence = set()
    seen_digest_for_version = {}                      # config_version -> record_digest

    for f, r in records:
        # 2.0 解析
        if not parseable(r):                          return RECOVERY_REQUIRED("PARSE_FAIL")
        # 2.1 严格序号（不使用 effective_min）
        if r.strict_sequence in seen_sequence:        return RECOVERY_REQUIRED("DUP_SEQUENCE")
        if r.strict_sequence != expected_seq:         return RECOVERY_REQUIRED("SEQ_GAP_OR_REORDER")
        # 2.2 前序摘要链
        if r.previous_record_digest != prev_digest:   return RECOVERY_REQUIRED("PREV_DIGEST_MISMATCH")
        # 2.3 记录摘要自洽
        if r.record_digest != digest(canonical(without_sig_and_digest(r))):
            return RECOVERY_REQUIRED("RECORD_DIGEST_MISMATCH")
        # 2.4 部署匹配
        if r.deployment_id != trust_root.deployment_id: return RECOVERY_REQUIRED("DEPLOYMENT_MISMATCH")
        # 2.5 签名（root key 状态 ACTIVE/RETIRED 可接受；REVOKED/COMPROMISED 拒绝）
        if not signature_valid(r, trust_root):        return RECOVERY_REQUIRED("SIGNATURE_INVALID")
        # 2.6 激活 id 严格单调、未复用
        if r.activation_id <= last_activation or r.activation_id in seen_activation:
            return RECOVERY_REQUIRED("ACTIVATION_NOT_MONOTONIC")
        # 2.7 版本单调（下界用 min_base，不用 effective_min）
        if r.config_version < trust_root.min_base:    return RECOVERY_REQUIRED("VERSION_BELOW_BASE")
        if r.config_version < last_config_version:    return RECOVERY_REQUIRED("VERSION_REGRESSION")
        # 2.8 同版本必须同摘要
        if r.config_version in seen_digest_for_version:
            if seen_digest_for_version[r.config_version] != r.record_digest:
                return RECOVERY_REQUIRED("FORK_SAME_VERSION")
        # 2.9 双摘要 + 共同决定绑定
        if not dual_digest_bound(r):                  return RECOVERY_REQUIRED("DUAL_DIGEST_UNBOUND")
        if not joint_decision_bound(r):               return RECOVERY_REQUIRED("JOINT_DECISION_UNBOUND")
        # 2.10 提交证据
        if r.commit_evidence_result != "VALID":       return RECOVERY_REQUIRED("COMMIT_EVIDENCE_INVALID")

        # 2.11 全部通过 → 纳入有效前缀，推进状态
        valid_prefix.append(r)
        seen_sequence.add(r.strict_sequence)
        seen_activation.add(r.activation_id)
        seen_digest_for_version[r.config_version] = r.record_digest
        expected_seq += 1
        prev_digest = r.record_digest
        last_activation = r.activation_id
        last_config_version = r.config_version

    # ---- 阶段 3：尾部完整性 ----
    if any(parseable(r) for _, r in records if parseable(r) and r.strict_sequence >= expected_seq):
        return RECOVERY_REQUIRED("TRAILING_RECORDS_AFTER_TRUNCATION")

    # ---- 阶段 4：派生（单向，扫描之后） ----
    effective_min = max(trust_root.min_base, max((r.config_version for r in valid_prefix), default=trust_root.min_base))
    current = valid_prefix[-1] if valid_prefix else None
    if current is None:
        return RecoveryResult(effective_min, None, SERVABLE=False, state="RECOVERY_REQUIRED")

    # ---- 阶段 5：服务水印一致性（C7-B） ----
    if not watermark_consistent(served_watermark, valid_prefix, effective_min):
        return RECOVERY_REQUIRED("WATERMARK_INCONSISTENT")   # 绝不回退

    # ---- 阶段 6：撤销检查 ----
    if is_revoked(current, trust_root):
        return RECOVERY_REQUIRED("CURRENT_REVOKED")

    return RecoveryResult(
        effective_min=effective_min,
        valid_prefix=valid_prefix,
        current_commit=current,
        currently_authorized=current,
        SERVABLE=True,
        state="ACTIVE"
    )
```

### 8.3 扫描算法的设计要点

1. **停止而非跳过**：任一条记录验证失败，扫描**停止**于该点，后续记录不纳入；不允许"跳过坏记录继续找更高版本"（这正是 R3.1 §17.2 与 §17.4 冲突的根源）。
2. **严格序号**：`strict_sequence` 从 1 连续递增，缺失即 `RECOVERY_REQUIRED`。这与 `config_version` 分离——版本可以因恢复重激活而不连续，但**提交序号不可不连续**。
3. **创世锚定**：第 1 条绑定 `min_base`，防止"删掉全部记录后从空集重新开始"。
4. **不使用 `effective_min`**：§8.4 可直接由独立审查逐行验证。

### 8.4 异常情形处理表（覆盖任务包列举的全部情形）

| 情形 | 算法步骤 | 结果 | 是否允许回退旧版本 |
|---|---|---|---|
| 缺失记录（seq 跳跃） | 2.1 `SEQ_GAP_OR_REORDER` | `RECOVERY_REQUIRED` | 否 |
| 记录损坏（解析失败） | 2.0 `PARSE_FAIL` | `RECOVERY_REQUIRED` | 否 |
| 序号跳跃 | 2.1 | `RECOVERY_REQUIRED` | 否 |
| 版本跳跃（不降但跳过若干号） | 通过（版本不要求连续，只要求不降且 ≥ min_base） | 纳入有效前缀 | 不适用（非回退） |
| 版本回退 | 2.7 `VERSION_REGRESSION` | `RECOVERY_REQUIRED` | 否 |
| 重复 `activation_id` | 2.6 | `RECOVERY_REQUIRED` | 否 |
| 同版本不同配置摘要 | 2.8 `FORK_SAME_VERSION` | `RECOVERY_REQUIRED` | 否 |
| 同一序号出现不同记录 | 2.1 `DUP_SEQUENCE` | `RECOVERY_REQUIRED` | 否 |
| 前序摘要不匹配 | 2.2 | `RECOVERY_REQUIRED` | 否 |
| 分叉链（某点后接不同后继） | 2.1（两条记录争用同一 expected_seq，先到者入前缀，另一条触发 `DUP_SEQUENCE` 或 `PREV_DIGEST_MISMATCH`） | `RECOVERY_REQUIRED` | 否 |
| 非法压缩（压缩记录未保持序号/前序链/签名） | 2.1/2.2/2.5 | `RECOVERY_REQUIRED` | 否 |
| 压缩合法性（如采用） | 见 §8.7 | 仅当压缩点由 ADMIN 签名且保留链摘要与见证计数才接受 | 否 |
| 历史记录有效但当前已撤销 | 阶段 6 `CURRENT_REVOKED` | `RECOVERY_REQUIRED`（不静默换用更旧的未撤销版本） | 否 |
| 记录存在但缺少可信提交证据 | 2.10 `COMMIT_EVIDENCE_INVALID` | `RECOVERY_REQUIRED` | 否 |
| `.tmp` 临时文件 | 阶段 1 过滤 | 忽略，不影响有效前缀 | 不适用 |

### 8.5 历史记录合法性 vs 当前授权（明确区分）

```
HISTORICALLY_VALID(r)  = r ∈ valid_prefix
CURRENTLY_AUTHORIZED(r) = HISTORICALLY_VALID(r)
                       ∧ r == current_commit
                       ∧ r.config_version >= effective_min
                       ∧ not is_revoked(r, trust_root)
                       ∧ watermark_consistent(...)
```

- `HISTORICALLY_VALID` 只说明"该记录在过去能通过签名/摘要/序列验证"，**不推出**当前可用。
- 一条历史记录可因撤销、被后继超越、水印不一致而不再 `CURRENTLY_AUTHORIZED`，但仍是合法历史（用于审计/历史验证，属 R-C 边界）。
- 禁止从"历史合法"直接推导"回退到该版本继续服务"——这是 R3.1 P1 被击穿的语义根源。

### 8.6 无法确定唯一可信历史

若出现以下任一情况，进入 `RECOVERY_REQUIRED`，**不得自动回退到旧版本继续服务**：

- 扫描在任意点失败；
- 存在无法解释的额外记录（尾部完整性失败）；
- 证据状态为 `UNKNOWN`（如见证不可达、密钥材料缺失）；
- 水印与有效前缀不一致。

### 8.7 日志压缩（如采用，必须满足）

- 压缩只能把「连续有效前缀的一段」替换为一个**带签名的压缩摘要记录**，不得改变 `strict_sequence` 连续性；
- 压缩记录必须携带被压缩段的起止序号、段摘要、`external_witness_counter`（若采用）与 ADMIN 签名；
- 压缩点之后_records 的 `previous_record_digest` 链必须重新锚定到压缩记录摘要；
- 违反任一条即 `RECOVERY_REQUIRED`。压缩本身是新原子操作，同样受 §9 提交边界约束。

---

## 9. Commit Point and Durability Model（C7-B 核心）

### 9.1 状态机（明确 Commit Point）

```
UNINITIALIZED
    │ ADMIN 部署 STAGED
    ▼
PREPARED                 配置已 staged；双端尚未 VERIFY
    │ 双端 VERIFY + READY（§10.2）
    ▼
COMMIT_PENDING           证据写入中；尚未达到承诺持久性；禁止对外副作用
    │ 提交证据达到承诺等级（Commit Point，见 §9.2）
    ▼
COMMITTED                commit record 可恢复验证；水印已推进
    │ 双端应用配置 + 共同激活决定确认（§10）
    ▼
ACTIVATING               一端或双端应用未完成
    │ 双端 LOCAL_CONFIG_VALID ∧ 共同决定有效
    ▼
ACTIVE                   允许对外服务（仍受 §11 门控）
```

旁支状态：`RECOVERY_REQUIRED`（任意状态检测到不一致/超时/证据失效）、`REVOKED`（安全撤销）。合法转移方向单向向前；`ACTIVE` 不得无证据回退到 `COMMITTED`/`PREPARED`。

**Commit Point** = 从 `COMMIT_PENDING` 到 `COMMITTED` 的那一次状态转移，其定义为：

> `commit record` 通过 §8 扫描等价的完整验证（签名、摘要、序号、前序链、双摘要、共同决定、提交证据 `VALID`），**且**该记录的持久性达到承诺等级（§9.3），**且** `served_watermark` 的推进与该提交在同一原子/同等级持久边界内完成。

### 9.2 首次对外副作用的准入（核心修复）

**不变量 I1**：`不可逆业务副作用` 只允许在 `state == ACTIVE ∧ COMMITTED 已确认 ∧ 门控通过（§11）` 时发生。

具体条件（全部满足才放行）：

1. 当前 `activation_id` 的提交已过 Commit Point（不是本地快验）。
2. `served_watermark` 已推进到该 `activation_id/config_version`，且持久等级 ≥ 承诺等级。
3. 双端共同激活决定文档有效且未过期/未撤销（§10、§12）。
4. 请求幂等键/去重已就位（§15），保证恢复后不重放。
5. E1 等不可逆副作用的专用准入：见 §9.6。

**危险路径消除对照**（审查报告 §4.2 时序 C）：

| 原路径 | R3.2 拦截点 |
|---|---|
| 写入 v2 | `COMMIT_PENDING`，禁止副作用 |
| 本地快验成功 | 仅 `TEST`/`ARCH` 候选，**不是** Commit Point；不放行 |
| 开始服务 v2 | 必须先过 §9.2 条件 1–3，即 Commit Point 已完成；否则门控拒绝 |
| 产生业务副作用 E1 | 必须满足 §9.2 条件 4–5；`served_watermark` 已记录"曾服务 v2" |
| 掉电，v2 commit 丢失 | 若模型承诺该故障 → 不可丢失；若不承诺 → 见 §9.3/§9.4 fail closed |
| 重启恢复 | §8 阶段 5 水印一致性：水印记 v2 但前缀无 v2 → `RECOVERY_REQUIRED`，**不回退 v1** |

### 9.3 持久性等级与 API 成功的诚实边界

| 等级 | 覆盖的故障 | 需要的机制 | 本环境状态 |
|---|---|---|---|
| `P0` | 进程崩溃（OS 仍在） | 文件 `write()` 返回；内存状态可从磁盘重建 | `ARCH` 可达 |
| `P1` | OS 崩溃/正常重启（磁盘固件缓存保留） | `FlushFileBuffers(file)` + 目录 flush + 确认目录项持久化语义 | 目录项持久化语义 `UNKNOWN`（Windows 文档未给出掉电级保证） |
| `P2` | 断电（含固件写缓存丢失） | 写缓存禁用或 FUA/强制刷 + 目录项落盘 + 电源故障测试 | `UNKNOWN`，需 T-17 类实测 |
| `P3` | 整机快照回滚 | 外部单调域（见证服务/TPM NV） | `UNKNOWN`；本机方案不可检测 |
| `P4` | 恶意管理员回滚 | 外部信任域 + 管理员不可达的单调状态 | `UNKNOWN`；本机方案不可检测 |

**API 成功 ≠ 持久性**（`UNKNOWN`，除非实测）：
- 文件写入成功：数据进入 OS 页缓存，不保证掉电存在。
- `flush` 返回成功：请求刷入存储，不保证磁盘/控制器缓存落盘，更不保证目录项。
- 文件重命名 / 原子替换成功：可见性原子（读者见旧或见新），不保证 rename 在掉电后保留。
- SQLite 事务提交成功：数据库一致性，不等于跨文件原子，也不等于掉电持久。

### 9.4 设计路径比较与选择

| 路径 | 内容 | 能覆盖 | 不能覆盖 / 代价 | 选择 |
|---|---|---|---|---|
| A 外部单调见证服务 | 提交点由独立服务的单调计数器确认；本机回滚被见证计数检测 | P0–P4（取决于服务可信度与可用性） | 服务失陷/不可用；网络分区时不可用；引入新信任主体 | 升级路径；当前 `DEPLOY-UNKNOWN`，不作为默认 |
| B TPM 硬件单调 | 使用 TPM NV 单调计数器/密封 | 宣称的 P0–P3 范围 | **实际能力、NV 写入寿命、与 OS 失陷的隔离、物理攻击模型均 `UNKNOWN`**；需权威 TCG 规范核实，本研究未核实，不声称可用 | 不默认采用，标 `UNKNOWN` |
| C 限制保证范围 | 只承诺 P0；对 P1+ 故障 fail closed 到 `RECOVERY_REQUIRED`，绝不回退 | P0 内的不可回退 | 可用性下降；断电/快照场景仍 `NOT_ESTABLISHED` | **默认选择**（诚实边界） |
| D 其他明确假设机制 | 例如 WORM 存储 + 双机热备共识 | 视机制而定 | 需独立论证，当前无证据 | 不采用 |

**裁决**：默认采用 **C**。理由：本机 Windows 文件机制无法证明 P2/P3/P4（§9.3，`UNKNOWN`），因此协议在这些故障上**事前 fail closed**，而不是事后声称已回退保护。若业务要求 P2+，必须升级到 A 并经过独立审查；在升级完成前，P1 在这些场景为 `NOT_ESTABLISHED`（§16.1）。**不默认 A/B 天然安全**。

### 9.5 故障矩阵（任务包 §4.2 要求）

| 故障位置 | 持久化状态 | 恢复预期 | 是否允许服务 | 状态来源与决策条件 |
|---|---|---|---|---|
| 配置写入前 | 旧版本有效（P0 可见） | 保留旧状态 | 按旧状态判断（门控通过才服务） | 阶段 2 前缀止于旧 commit；水印匹配旧版本 |
| 配置写入后、Commit Point 前 | 未提交（STAGED/COMMIT_PENDING） | 不得误认新版本提交 | fail closed | `.tmp`/无 commit evidence；§8 阶段 1 过滤或 2.10 失败 |
| Commit Record 写入后、见证未确认 | 见证状态待确认（证据 `UNKNOWN`） | 不得猜测 | fail closed | 2.10 `COMMIT_EVIDENCE_INVALID` → `RECOVERY_REQUIRED` |
| Commit Point 后 | 已提交（承诺等级内） | 恢复新版本或停服 | 不得回退 | 阶段 2 前缀含新 commit；阶段 5 水印匹配；回退会被 2.7/2.2 拒绝 |
| 双端激活期间 | 部分激活（ACTIVATING） | 进入协调恢复 | 不得单边放行 | §10/§11 双端门控；一端非 ACTIVE 则两端 fail closed |
| 首次业务副作用后 | 已执行（水印已推进） | 业务请求不得重放 | 必须有可信恢复证据 | 阶段 5 水印一致性；§15 幂等去重 |

### 9.6 E1 不可逆副作用专用准入

除了 §9.2 通用条件，E1（授权/Journal INTENT/RESULT/签名 receipt 等不可逆副作用）还需：

1. 请求携带幂等键 `operation_id`，且在 `served_watermark` 对应 epoch 内未执行过（§15.2）。
2. Service 与 Executor 双端门控均通过（§11），不得仅凭 Executor 最终拒绝作为系统放行依据。
3. 若决定文档临近 `expiry`，按 §12.3 处理在途请求，不得在新请求上放行。
4. 恢复后，已执行但未持久化 RESULT 的请求按 §17 时序 T11 处理（不重放、不产生第二个副作用）。

---

## 10. Service/Executor Joint Activation Protocol（C8）

### 10.1 三个命题必须分离（不得互相替代）

| 命题 | 表述 | R3.2 是否建立 | 依据 |
|---|---|---|---|
| ① | Executor 不执行与其实际配置不匹配的请求 | 协议层建立（`ARCH`） | §10.5 `LOCAL_CONFIG_VALID` |
| ② | Service 不接受与其实际配置不匹配的业务请求 | 协议层建立（`ARCH`） | §11 Service 侧门控（R3.1 缺失） |
| ③ | 整个多 Agent 系统不产生不符合共同激活决定的业务结果 | **强实时语义 `NOT_ESTABLISHED`** | §12 分区/TOCTOU；§16.3 |

**硬约束**：①成立 ≠ ②成立 ≠ ③成立。R3.1 的默认方案 C 用①替代②③；R3.2 明确禁止这种替代，①和②都要求独立门控，③保留诚实边界。

### 10.2 共同激活决定文档 `joint_decision`

```
joint_decision = {
  schema, deployment_id, activation_id, config_version,
  decided_by,                     # 决定主体（C10 类型 #9）
  service_identity, service_config_digest,
  executor_identity, executor_config_digest,
  joint_decision_digest,          # digest(canonical(joint_decision_without_signature))
  epoch, sequence,
  not_before, expiry, revocation_epoch,
  commit_record_digest,
  external_witness_id?,           # 如采用
  signature_b64                   # decided_by 签名
}
```

- 生成时机：§7.5 完整更新流程的双端 VERIFY/READY 之后、Commit Point 之前。
- 验证主体：Service 与 Executor 各自按信任根 `decided_by` 公钥验签（`ARCH`）。
- 决定文档与 commit record 通过 `commit_record_digest` 与 `joint_decision_digest` **双向绑定**：commit 的 `joint_decision_digest` 必须等于该文档摘要，文档的 `commit_record_digest` 必须等于 commit 摘要。

### 10.3 双端状态变量（精确定义）

| 状态 | 定义 | 持久/内存 |
|---|---|---|
| `LOCAL_CONFIG_VALID` | 当前进程**内存中实际加载**的配置实例 digest == 本端 commit 绑定摘要 | 内存（加载后不可变） |
| `LOCAL_COMMIT_VALID` | 本端生效 commit 满足 §8 扫描并通过 Commit Point | 持久 + 启动重验 |
| `ACTIVATION_VALID` | `joint_decision` 签名有效、`activation_id` 单调未复用、未撤销、双摘要一致 | 持久 |
| `LOCAL_ACTIVE` | 本端已应用该 commit 指向的配置实例，且应用后未发现替换 | 内存 + 应用标记 |
| `JOINT_DECISION_EFFECTIVE` | 共同决定文档在有效期内、未撤销、双端身份与摘要一致、见证状态一致 | 持久 + 每次请求检查 |
| `PEER_READY_CONFIRMED` | 对端在决定生成阶段经认证报 READY（**不是运行时实时 ACTIVE**，见 §12） | 持久（决定文档的一部分） |
| `IS_SERVING` | §11 门控计算 | 内存判定 |

### 10.4 双边更新流程（12 步，替代 R3.1 §7.5 的 10 步）

1. ADMIN 可信环境生成新配置（Service + Executor）与清单。
2. 清单签名私钥签规范化清单（复用 `canonical.py:13/30`，`SRC`）。
3. 预部署两份配置与清单到两端 `STAGED`（物理分离目录）。
4. 两端各自 VERIFY：验签 → 核 `deployment_id` → `config_version >= min_base`（独立锚点）→ 比对双 digest 与 key 状态。
5. 两端各自报 READY（认证报告，绑定配置摘要与 `activation_id`）。
6. `decided_by` 校验两端 READY 报告与重新计算的 STAGED digest（防 READY 后被替换）。
7. `decided_by` 签发 `joint_decision`（§10.2）。
8. 激活主体写 `commit record`，`state = COMMIT_PENDING`。
9. 提交证据达到承诺等级 → `state = COMMITTED`，推进 `served_watermark`（Commit Point）。
10. 两端依据同一 `activation_id` 应用到本地 `ACTIVE`（`ACTIVATING`）。
11. 双端 `LOCAL_CONFIG_VALID ∧ LOCAL_ACTIVE` → 进入 `ACTIVE`（受 §11 门控）。
12. 旧 `activation_id` 转 `STALE`（仅历史合法，不 CURRENTLY_AUTHORIZED）。

任一前置条件失败 → `RECOVERY_REQUIRED`，不推进状态，不放行新请求。

### 10.5 配置不可变性（关闭"验证后重读"TOCTOU，保留 R3.1 §18.3）

```
1. 从 STAGED 读取配置字节流到内存（一次读取）
2. 立即冻结为不可变快照（不保留磁盘路径引用）
3. 在 snapshot 上计算 digest
4. 校验 digest == commit 绑定 digest —— 不一致拒绝应用
5. 配置实例 = snapshot（进程后续所有读取只走该内存实例）
6. 应用后再次校验 instance.digest == commit 绑定 digest
```

- 禁止"先验磁盘摘要 A → 再读同一路径内容 B 使用"。
- 配置实例携带 `source_activation_id`；`LOCAL_CONFIG_VALID` 要求它等于当前生效 commit 的 `activation_id`。
- 验证后磁盘文件被替换：不影响已加载实例；下次激活的 §10.4 步骤 6 重验会检出。

---

## 11. System-level Serving Gate（C8 核心：双端独立门控）

### 11.1 Service 侧门控（`ARCH` / `TODO`）

```
service_is_serving =
    LOCAL_CONFIG_VALID
 AND LOCAL_COMMIT_VALID
 AND ACTIVATION_VALID
 AND LOCAL_ACTIVE
 AND JOINT_DECISION_EFFECTIVE
 AND (external_witness_state_ok if durability_level >= P2)
```

- **所有** Service 业务入口在授权/读取路径之前检查（对应 `journal_service.py:306/346`，`SRC` 的位置）；为假则 fail closed。
- 这直接修复 R3.1 §18.5 "Service 自身若 `IS_SERVING=true` 可接受请求"的缺口：R3.2 要求 Service 本地也必须满足 `JOINT_DECISION_EFFECTIVE`，单边 ACTIVE 时 Service 侧同样拒绝。

### 11.2 Executor 侧门控（`ARCH` / `TODO`）

```
executor_is_serving =
    LOCAL_CONFIG_VALID
 AND LOCAL_COMMIT_VALID
 AND ACTIVATION_VALID
 AND LOCAL_ACTIVE
 AND JOINT_DECISION_EFFECTIVE
 AND (external_witness_state_ok if durability_level >= P2)
```

- 在 `_require_local_identity()`（`journal_backed_executor.py:711`，`SRC`）之前检查；为假 fail closed。

### 11.3 单边 ACTIVE 的确定性处理

| 场景 | Service 门控 | Executor 门控 | 系统业务结果 | 说明 |
|---|---|---|---|---|
| Service ACTIVE、Executor 未 ACTIVE | `JOINT_DECISION_EFFECTIVE=false` → 拒绝 | 本地非 ACTIVE → 拒绝 | 不产生 | 修复 R3.1 默认方案 C 的放行 |
| Executor ACTIVE、Service 未 ACTIVE | 本地非 ACTIVE → 拒绝 | `JOINT_DECISION_EFFECTIVE=false` → 拒绝 | 不产生 | 对称 |
| 双端 ACTIVE、决定过期 | 两端 `JOINT_DECISION_EFFECTIVE=false` | 同左 | 不产生 | 刷新或 `RECOVERY_REQUIRED` |
| 双端 ACTIVE、一端崩溃 | 存活端门控在发现不一致/超时后失效 | —— | 在途按 §12.4 | 不靠"Executor 最终拒绝" |

### 11.4 与 R3.1 的差异（必须标注）

- R3.1 §18.5 把 `PEER_ACTIVE_CONFIRMED` 标为可选（`[AND PEER_ACTIVE_CONFIRMED]`），默认方案 C 放弃 P3。
- R3.2 废弃该设计；`JOINT_DECISION_EFFECTIVE` 为**必需**，且定义在决定文档（持久、签名、绑定摘要）而非瞬时 peer 布尔。
- 但注意：这不是"实时对端 ACTIVE"（§12），因此 P3 的强语义仍未建立。

---

## 12. Lease and Network Partition Analysis（C8 关键诚实分析）

### 12.1 租约方案七问（逐项回答，不得回避）

| 问题 | R3.2 回答 |
|---|---|
| 租约由谁签发？ | `decided_by`（信任根登记的决定主体，`ARCH`）；或对端用其通道密钥在决定生成阶段签发 READY 确认（`ARCH`，密钥定义见 §14） |
| 签发者信任根是什么？ | 信任根字段 4/7/9（`decided_by`、`service_pubkey_id`、`executor_pubkey_id`）`ARCH`；生产安装 `DEPLOY-UNKNOWN` |
| Service/Executor 如何相互认证？ | 双向通道公钥 + 消息签名（`ARCH`）；当前源码无生产装配（`SRC`：§3.1），属 `TODO` |
| 通道密钥如何产生/存储/轮换/撤销？ | §14.2 密钥生命周期；实现 `TODO` |
| `decided_by` 如何验证？ | 按信任根 `decided_by` 公钥验签；未知/撤销 key fail closed（`ARCH`） |
| 租约是否绑定双端实际配置摘要？ | 是：`service_config_digest`、`executor_config_digest`、`joint_decision_digest`（§10.2） |
| 租约如何绑定 `activation_id/deployment_id/epoch/sequence`？ | 全部为 `joint_decision` 字段并进摘要（§10.2） |
| 如何防重放？ | `epoch`+`sequence` 单调 + `activation_id` 未复用 + 签名覆盖；拒绝旧 `epoch`/重复 `sequence` |
| 过期如何判定？ | 用**本端单调时钟**计时 TTL，不信任对端墙上时钟（`ARCH`） |
| 墙上时钟不可信怎么办？ | 不用于新鲜性判据；只记录日志（§9.2 evidence `observed_at` 同理） |
| 单调时钟是否可信？ | 本端单调时钟作为 TTL 计时器可信（`ARCH`）；跨机比较 `UNKNOWN` |
| 对端在租约有效期内崩溃？ | **租约仍有效但不对端实时 ACTIVE** → 见 §12.3/§12.4，P3 不成立 |
| 网络分区？ | 租约无法刷新 → 到期后 `JOINT_DECISION_EFFECTIVE=false` → fail closed；分区期间新请求被拒（`ARCH`） |
| 租约过期后如何保证立即停服？ | 每个请求入口重新计算门控；过期即拒（`ARCH`）；在途请求见 §12.4 |
| 每个业务入口如何执行门控？ | §11.1/§11.2 统一入口；实现 `TODO` |
| 已在处理中的请求如何处理？ | §12.4 |

### 12.2 核心判断：短期租约是否满足原始 P3？

**回答：不满足。**

- 租约能证明的是：`decided_by` 在某个 `not_before` 时刻做过一次共同决定，且该决定在 `expiry` 前未被撤销。
- 租约**不能**证明：此刻对端进程仍 ACTIVE、仍持有相同配置、未崩溃、未分区。
- 因此"租约有效" ≠ "对端此刻实时 ACTIVE"，这是两件不同的事。禁止偷换（`ARCH`）。
- 短期租约提供的是**有界陈旧性**（bounded staleness）：门控所依据的共同决定最多陈旧 TTL 时长。这是可证明的弱性质 `P3′`，不是原始 P3。

### 12.3 P3 与 P3′ 的严格区分

| 性质 | 表述 | 可证明性 | 状态 |
|---|---|---|---|
| **P3（原始）** | 任一端此刻非 ACTIVE，系统即不放行业务服务（实时语义） | 在异步网络分区 + 非原子跨进程切换下，需要实时读对端状态；任何缓存/租约都不能保证"此刻" | **`NOT_ESTABLISHED`** |
| **P3′（弱化）** | 系统只在存在未过期的共同激活决定、且双端加载摘要与决定一致时放行；对端状态最多陈旧 TTL | 协议层可推导（`ARCH`）；依赖决定文档、双向认证、TTL 刷新 | `ESTABLISHED_UNDER_ASSUMPTIONS`（假设决定者可信、通道密钥未失陷、TTL 及时刷新） |

**硬约束**：`P3′` 的成立不得被写成 `P3` 成立；不得通过"降低 P3 定义"使方案看起来可实现（§2 定义保持不变）。

### 12.4 TOCTOU 时序与阻断

```
Service 确认共同决定有效（t1）
    ↓
Executor 崩溃 / 配置状态变化（t2，t1<t2<expiry）
    ↓
Service 在租约有效期内继续接收新请求（t3）
    ↓
系统产生不符合共同激活决定的副作用（t4）
```

阻断机制：

1. **请求级重新门控**：每个新请求入口重新计算 §11 门控（非一次确认长期有效）。
2. **决定有效性而非对端实时状态**：门控检查 `JOINT_DECISION_EFFECTIVE`（决定文档未过期/未撤销、本端摘要匹配），不检查"对端此刻 ACTIVE"；这把所有请求约束到同一共同决定，但**不能**消除 t2 后对端崩溃的可能（`P3′` 边界）。
3. **在途请求处理**：请求进入业务处理后，若 `expiry` 到达或对端失联，已产生的副作用按 §15 幂等键处理，不重放；新请求一律拒绝。
4. **网络分区**：分区即停止刷新决定；到期后两端 fail closed（可用性代价，安全优先）。
5. **强实时 P3 的候选机制**（供独立审查评估，不在本阶段采用）：
   - 严格协调协议：每次请求前做同步屏障（双端同时确认 ACTIVE 并原子切换）；
   - 但这把可用性绑定到同步 IPC 与对端存活，且仍无法证明跨进程原子性；
   - 当前标记 `NOT_ESTABLISHED` + `TODO`，不宣布通过。

### 12.5 时钟与单调性边界

- 墙上时钟：不可信，仅日志（`UNKNOWN`）。
- 本端单调时钟：可作 TTL 计时（`ARCH`）；进程重启后 TTL 重置，需重新获取决定文档。
- 跨机时钟比较：`UNKNOWN`，不作为新鲜性依据。
- 见证单调计数：若采用 A 路径，计数由见证服务维护，本机不可回退（`ARCH`，见证服务失陷见 §14.4）。

---

## 13. Windows ACL and Effective Access Semantics（C9 核心）

### 13.1 R1-r 修复保留（已闭合部分）

- R1-r（Read 肯定性）：`must_read_sids`（含当前 Executor SID）中存在 allow 掩码**覆盖 `READ_BITS`**（非仅"非零"）。
- R1-w（Write 肯定性）：独立于 R1-r；write-only ADMIN 永远不能满足 R1-r。
- 保留 R3.1 §19.2 裁决；write-only ADMIN 假阳性已关闭（`ARCH`，对照 `dacl_problems:274-320` 规则 1 旧语义，`SRC`）。

### 13.2 权威语义来源（Microsoft 官方文档，本轮实际查阅）

| 来源 | 关键语义 |
|---|---|
| `MS-DTYP 2.5.3.2 Access Check Algorithm Pseudocode`（learn.microsoft.com/zh-hk/openspecs/windows_protocols/ms-dtyp/4f1bbcbb-814a-4c70-a11e-2a5b8779a6f9） | `RemainingAccess` 初始为请求掩码；ALLOW ACE 命中则**从 RemainingAccess 移除**其掩码；DENY ACE 命中仅当"其掩码与**当前 RemainingAccess** 有交集"才拒绝；最终 `RemainingAccess==0` 才成功。owner 隐式获得 `READ_CONTROL`/`WRITE_DAC`（当 DACL 无 owner ACE）；NULL DACL 授予所有访问；空 DACL 拒绝所有（除 owner 隐式）；`SeTakeOwnershipPrivilege` 可满足 `WRITE_OWNER`；`SeSecurityPrivilege` 可满足 `ACCESS_SYSTEM_SECURITY` |
| `How AccessCheck Works`（learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object） | 系统按 DACL **顺序**检查 ACE，直到"DENY 命中任一请求权限"或"ALLOW 满足全部请求权限"或"全部检查完仍有未允许权限（隐式拒绝）"；"Because the system stops checking ACEs when the requested access is explicitly granted or denied, the order of ACEs in a DACL is important" |
| `Order of ACEs in a DACL`（learn.microsoft.com/en-us/windows/win32/secauthz/order-of-aces-in-a-dacl） | preferred/canonical order：显式 ACE 在继承 ACE 之前；显式组内 DENY 在 ALLOW 之前；继承 ACE 按继承层级，每层 DENY 在 ALLOW 之前；"It is the caller's responsibility to ensure that the ACEs are added in the proper order" |

### 13.3 更正 R3.1 §19.4 的错误概括

- **废弃**：R3.1 §19.4 "DENY 优先于 ALLOW = Windows AccessCheck 语义"的全局表述。
- **更正**：Windows AccessCheck 是**按 ACE 顺序求值 + RemainingAccess 位清除**。一个 DENY ACE 只有在"其掩码与当前尚未被 ALLOW 满足的请求位有交集"时才拒绝。若某权限已被前面的 ALLOW 满足（从 RemainingAccess 移除），后面的 DENY 不再拒绝它。
- **形状模型的适用边界**：R3.1 R4 的"先收集全部 DENY、命中即拒绝"是**拒绝占优的保守形状模型**，仅在 DACL 为 canonical ordering（所有显式 DENY 在显式 ALLOW 之前，且无继承干扰）时与 AccessCheck 等价。R3.2 要求把这一点写进 L1 契约（§13.4），不得声称 L1 在任意 ACE 顺序下等价于 AccessCheck。

### 13.4 三层判定结构（不得混淆）

| 层 | 内容 | 能力 | 状态 |
|---|---|---|---|
| **L1** DACL 结构与策略约束 | R1-r/R1-w/R2/R3/R4 + canonical ordering 形状检查 + owner ∈ {ADMIN, Administrators, SYSTEM} + PROTECTED + 父目录链 + reparse + `DELETE_CHILD`/`WRITE_DAC`/`WRITE_OWNER` | 形状检查；要求顺序保持的 ACE 视图才能验证 canonical ordering | `ARCH`/`TEST`（断言存在，`TEST-RUN` 无） |
| **L2** 有效权限计算及 Windows 访问检查语义 | 按 MS-DTYP 2.5.3.2 顺序求值，含 owner 隐式、继承、DENY/ALLOW 按序、NULL/空 DACL | 需要顺序保持的 `DaclView` 与真实 AccessCheck 语义实现 | `UNKNOWN`（当前 `DaclView` 无顺序能力，见 §13.5） |
| **L3** 真实 Windows 账户与文件系统行为测试 | 双账户 token 实际 Read/Write/Deny | 实测 | `UNKNOWN`（本轮未运行；需 §20 前置测试） |

**硬约束**：L1 通过 ≠ L2 有效访问 ≠ L3 真实可访问。不得把 L1 通过描述为 L2/L3 已通过。

### 13.5 `DaclView` 局限（必须显式处理）

- **事实**（`SRC`，`journal_fileacl.py:149-163`）：`allow`/`deny` 是按 SID 的 OR 掩码，`read_dacl` 逐 ACE 合并，明确不保留 ACE 顺序；丢弃 owner；不检查 `PROTECTED_DACL`。
- **后果**：L1 无法判断 DACL 是否 canonical，也无法实现真正的"按 AccessCheck 顺序求值"。§13.3 的等价性条件（canonical ordering）在当前数据结构下**不可验证**。
- **修订要求**（`TODO`）：
  - 要么扩展 `DaclView` 保留原始 ACE 顺序（含 inherited flag、owner、PROTECTED 标志），使 L1 能验证 canonical ordering；
  - 要么明确 L1 只做保守形状检查，**不声称**与 AccessCheck 等价，L2 保持 `UNKNOWN`；
  - 不得在现状下声称"有效权限按 Windows AccessCheck 语义"。

### 13.6 逐项 ACE 与对象属性策略

| 项 | 策略 | 层 |
|---|---|---|
| NULL DACL | OS 语义 = 授予所有访问（`MS-DTYP`）；本规范形状检查视作 Everyone:GENERIC_ALL → fail closed（**这是策略拒绝，不是语义等价**） | L1/L2 |
| Empty DACL | 无 allow ACE → R1-r 失败 → fail closed（owner 隐式仅对 owner 成立） | L1/L2 |
| Owner 权限 | owner 隐式 `READ_CONTROL`/`WRITE_DAC`（DACL 无 owner ACE 时）；owner ∈ {ADMIN, Administrators, SYSTEM}；否则 fail closed | L1/L2 |
| ACE 顺序 | 要求 canonical ordering（显式 DENY 先于 ALLOW；继承在后）；顺序保持视图缺失时 L1 `UNKNOWN` | L1/L2 |
| 继承 ACE | 要求 PROTECTED_DACL；非 PROTECTED 视继承风险 fail closed；继承 ACE 顺序按层级 | L1/L2 |
| Protected DACL | 文件与父目录均必须 PROTECTED（`DESIGN_REQUIRED`，当前 `read_dacl` 不检查，`SRC`） | L1 |
| 父目录权限 / `DELETE_CHILD` | 校验文件与父目录链 traverse；Executor 不得持父目录 `DELETE_CHILD` | L1/L2 |
| Reparse Point | 拒绝；realpath 与配置路径比对（当前无 realpath 校验，`SRC`/`TODO`） | L1/L3 |
| `WRITE_DAC` / `WRITE_OWNER` | Executor/其他 Executor/Service 不得持有；仅 ADMIN/TCB 可持有（注意 owner 隐式 `WRITE_DAC` 与 `SeTakeOwnershipPrivilege`） | L1/L2 |
| 文件替换与目录替换 | Executor 无 Write/DELETE/WRITE_DAC/WRITE_OWNER；父目录无 `DELETE_CHILD`；拒绝 reparse | L1/L2/L3 |
| SYSTEM / Administrators | TCB，FullControl（平台能力边界，代码层不可防）；不得充当 `service_sid` 或部署主体 | 策略 |

### 13.7 L3 实测状态

本轮未运行 Windows 多账户测试；L2/L3 全部 `UNKNOWN`。实现前置条件（§20）列出必须实测的项（T-01–T-18 及新增 ACL 顺序专项）。**没有真实 Windows 多账户测试，不得把 ACL 保证写成已验证。**

---

## 14. Identity and Key Lifecycle（C10 核心）

### 14.1 信任主体清单（13 类，不得混为一谈）

| # | 主体 | 可以 | 不可以 | 依据 |
|---|---|---|---|---|
| 1 | 普通业务 Agent | 通过门控后提交业务请求 | 读/写配置域；绕过 Service/Executor 门控 | §11 |
| 2 | Service 进程身份 | 读 Service 配置；验共同决定；持 Service 通道密钥 | 写 Executor 配置/信任根/commit；单独放行系统服务 | §5.2 字段 6/7；§11.1 |
| 3 | Executor 进程身份 | 读 Executor 配置/信任根/commit（只读）；持 Executor 通道密钥 | 写配置/信任根/commit；改 DACL/owner | §3.1 `journal_identity.py:558/701` |
| 4 | Service 配置管理员 | 写 Service 配置 | 写 Executor 配置/信任根/commit（除非兼独立部署管理员） | §14.2 |
| 5 | Executor 配置管理员 | 写 Executor 配置 | 写信任根/commit；以配置写权限冒充签名主体 | §14.2 |
| 6 | 独立部署管理员（ADMIN） | 信任根/min_base/清单/commit 带外安装与签名 | 在运行期被代码约束（其签名行为是"合法"的） | §5.1 |
| 7 | Service 通道密钥持有者 | 以 Service 身份签发 READY/确认 | 签 `joint_decision`（除非兼决定者）；改 commit | §14.2 |
| 8 | Executor 通道密钥持有者 | 以 Executor 身份签发 READY/确认 | 签 `joint_decision`；改 commit | §14.2 |
| 9 | 共同激活决定者（`decided_by`） | 签 `joint_decision`，推进 epoch | 改配置内容/信任根（除非兼 ADMIN） | §10.2 |
| 10 | 外部单调见证服务 / TPM 主体 | 提供单调计数/见证确认 | 签配置清单/共同决定（职责分离） | §9.4 A/B |
| 11 | Windows SYSTEM | TCB，全部能力 | ——（代码层不可防） | §3.1 |
| 12 | Windows Administrators | TCB，可取 owner/改 DACL/改信任根/删 commit | ——（代码层不可防） | §13.6 |
| 13 | ADMIN 签名密钥持有者 | 签清单/信任根/commit（合法材料） | 运行时被"验签通过"无法区分合法与失陷 | §14.3 |

> 分离要点：ADMIN 部署签名主体（#6/#13）≠ Windows Administrators（#12）；Service 进程（#2）≠ SYSTEM（#11）；通道密钥持有者（#7/#8）≠ 决定者（#9）。R3.1 的 11 类扩展为 13 类以覆盖通道密钥持有者与业务 Agent。

### 14.2 密钥生命周期

| 阶段 | 根信任密钥 | 清单签名密钥 | Service/Executor 通道密钥 | 决定者密钥 |
|---|---|---|---|---|
| 生成 | ADMIN 可信环境（`TODO`） | ADMIN（`TODO`） | 按身份生成（`TODO`） | 决定者（`TODO`） |
| 存储 | 信任根公钥 + 带外保护私钥 | ADMIN 私钥带外 | 进程受保护存储（`TODO`；当前源码无私钥保护机制，`SRC`） | 决定者受保护（`TODO`） |
| 安装 | 信任根带外安装 | 公钥入信任根 `key_id` | 公钥入信任根字段 7/9 | 公钥入信任根字段 4 |
| 轮换 | 旧根背书新根 → 过渡双根 → `RETIRED` | 加新 key → 签新清单 → 旧 `RETIRED` | 加新 `pubkey_id` → 重签决定 → 旧 `RETIRED` | 加新决定者 → 重签决定 |
| 撤销 | `REVOKED`/`COMPROMISED` 入信任根 | 立即 `REVOKED` + 重签 | `REVOKED` → 相关确认失效 → `RECOVERY_REQUIRED` | `REVOKED` → 决定失效 |
| 版本升级 | `deployment_id` 更换（完整重部署） | 随清单 | 随身份 | 随决定者 |
| 恢复重建 | ADMIN 物理核验 + 带外安装（§14.4） | 重签全部清单 | 重新安装 | 重新登记 |
| 未知处理 | 未知 key → fail closed（`ARCH`） | 同左 | 未知 `pubkey_id` → fail closed | 未知决定者 → fail closed |
| 根回滚 | 本机不可检测（`UNKNOWN`）→ 外部见证/带外核对 | —— | —— | —— |

- 过渡期禁止降级：未知/撤销 key、旧版本 `< min_base` 一律 fail closed（`ARCH`）。
- 撤销状态向离线端传播：`DESIGN_REQUIRED`/`UNKNOWN`；超期 fail closed。

### 14.3 失陷分析（13 类，逐项给安全后果/检测/恢复）

| 失陷 | 安全后果 | 检测能力 | 恢复策略 |
|---|---|---|---|
| Service 进程失陷（#2） | 可伪造 READY/确认，尝试推动决定生成；不能改 commit/信任根（假设权限分离） | 签名验签可检出未授权决定者签发；伪造的 Service READY 需 Service 通道密钥 | 撤销 Service 通道密钥（#7）；`RECOVERY_REQUIRED`；重启重新 VERIFY |
| Executor 进程失陷（#3） | 无写权限/无私钥 → 不能改配置/签名（前提非管理员运行 + DACL 正确） | 验签 + 版本比较；DACL 仅形状（`SRC`） | fail closed；重部署 |
| Service 通道密钥失陷（#7） | 可伪造 Service READY/确认，冲击 `P3′` 的前提（决定者被误导） | 决定者重新验签 + 双摘要比对可能检出不一致；已签发决定无法本地识破 | 密钥 `REVOKED`；重签决定；评估窗口证据（`UNKNOWN`） |
| Executor 通道密钥失陷（#8） | 对称于 #7 | 同左 | 同左 |
| ADMIN 签名密钥失陷（#13） | 可签任意"合法"清单/commit/信任根 | **本地验签无法通过**（签名是真的）→ 只能带外发现 | 立即 `REVOKED` + 重签 + 评估窗口；更换 `deployment_id` |
| Windows Administrators 失陷（#12） | 可取 owner/改 DACL/改信任根/删 commit → 来源真实性与抗回滚失效 | 本地不能（TCB） | 带外审计/重装；本机保证不成立 |
| SYSTEM 失陷（#11） | 全能力失效 | 本地不能 | 同上 |
| 外部单调见证服务失陷（#10） | 可伪造见证确认 → P2/P3 承诺失效 | 签名/一致性可部分检出 | 切换备用见证/停机；`UNKNOWN`（服务设计未实现） |
| TPM 不可用（#10） | 退化为方案 C 保证边界 | 明示降级 | 不声称抗快照；`UNKNOWN` |
| 网络分区 | 决定无法刷新 → 到期 fail closed（可用性代价） | 门控检测 TTL 到期 | 恢复通信后重新共同决定 |
| 时钟回拨 | 墙上时钟不可信，不作为新鲜性依据 → 无安全影响 | TTL 用本端单调时钟 | —— |
| 配置文件回滚 | §8 扫描 + `min_base` + 水印一致性检出（进程/P0 级） | 验签 + 序号 + 摘要 + 水印 | `RECOVERY_REQUIRED`；不回退 |
| Commit Record 回滚 | §8 前序摘要链 + 严格序号 + 水印检出（删除最高记录若水印已推进 → 不一致） | 见 §8.4 | `RECOVERY_REQUIRED`；不回退 |

**边界重申**：#11/#12/#13 与见证服务失陷下，本机软件无法维持来源真实性/新鲜性；R3.2 不宣称这些场景可防，不把方案 C 等同硬件/远程单调状态。

---

## 15. Replay and Recovery Semantics（P6）

### 15.1 恢复不重放业务请求

- 恢复流程只推进**配置激活状态**（§8/§9），不重放 Journal 条目（`journal_service.py:306/346` 的归属检查保留，`SRC`）。
- 历史证据验证属 R-C 边界（`AuthorityJournal` 单一 `verify_key`，`SRC`），不因恢复而重新执行业务副作用。

### 15.2 幂等与去重（`TODO`）

- 每个业务请求携带 `operation_id`；在 `served_watermark` 对应 epoch 内维护已执行集合（或幂等键 → RESULT 映射）。
- 恢复后：若 `operation_id` 已执行且 RESULT 已持久化 → 返回原 RESULT，不产生第二个副作用。
- 若已执行但 RESULT 未持久化（§17 时序 T11）→ 不重放，进入 `RECOVERY_REQUIRED`，由 ADMIN/带外核对决定补偿；禁止自动重试造成双副作用。
- 幂等机制的载体（Store / Journal / 独立表）为 `TODO`，本阶段只定义语义。

### 15.3 `served_watermark` 定义

```
served_watermark = {
  schema, deployment_id, activation_id, config_version,
  joint_decision_digest,
  durability_level,          # 必须与对应 commit 一致
  signature_b64,             # 推进时签名（防未授权推进）
  witness_counter?           # 外部见证计数（如采用）
}
```

- 推进时机：Commit Point（§9.1），在首次副作用之前（§9.2）。
- 单调只升；回退/不一致 → `RECOVERY_REQUIRED`（§8 阶段 5）。
- 与 commit record 在同一持久边界推进（§9.1 Commit Point 定义）。

---

## 16. P1–P6 Security Properties（逐项重新论证）

每项包含：精确定义、必要前提、协议保证、失败条件、反例时序、证据分类、是否 `ESTABLISHED`。

### 16.1 P1 已提交配置版本不可回退

- **定义**：一旦某版本过 Commit Point，任何后续恢复不得使系统回到更低 `config_version` 并对外服务。
- **前提**：信任根 `min_base` 独立且未被回滚；§8 扫描实现正确；承诺持久等级覆盖所考虑的故障。
- **保证**：§8 阶段 2 的序号/前序链/版本单调 + 阶段 5 水印一致性 + 撤销检查，使回退触发 `RECOVERY_REQUIRED` 而非服务旧版本。
- **失败条件**：信任根/水印/commit 同域被回滚（P3/P4 故障）；见证失陷；实现偏差。
- **反例时序**：§17 时序 T4（v2 服务后掉电）、T7（删最高记录）。
- **证据分类**：`ARCH`（协议层）；实现 `TODO`；掉电/快照 `UNKNOWN`。
- **状态**：承诺模型（P0）内 `ESTABLISHED`；断电/快照/恶意管理员场景 **`NOT_ESTABLISHED`**。

### 16.2 P2 每个实际使用的配置实例绑定同一共同激活决定

- **定义**：Service 与 Executor 实际加载的摘要必须与同一 `joint_decision` 绑定。
- **前提**：不可变快照（§10.5）；决定文档双向绑定（§10.2）；验签正确。
- **保证**：`LOCAL_CONFIG_VALID` + `ACTIVATION_VALID` + `JOINT_DECISION_EFFECTIVE` 联合判定。
- **失败条件**：决定者密钥失陷；两端加载摘要不一致但门控被绕过；实现偏差。
- **反例时序**：§17 时序 T8（决定后替换 STAGED）。
- **证据分类**：`ARCH`；实现 `TODO`。
- **状态**：协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`（决定者可信、验签正确）；**非**形式化证明。

### 16.3 P3 单边 ACTIVE 不放行系统业务服务（原始定义，不降级）

- **定义**：任一端此刻非 ACTIVE 或两端决定不一致，系统不放行业务服务（实时语义）。
- **前提**：需要实时获知对端此刻状态；异步网络分区与非原子跨进程切换下无法保证。
- **保证**：协议层可保证 `P3′`（§12.3），但不能保证 P3 的实时语义。
- **失败条件**：对端崩溃但决定仍有效（租约窗口内）；网络分区；时钟/租约陈旧。
- **反例时序**：§12.4 TOCTOU；§17 时序 T5（Service ACTIVE、Executor 未 ACTIVE）、T6（Executor 后分区）。
- **证据分类**：`ARCH`；无实测。
- **状态**：**`NOT_ESTABLISHED`**（保留原始定义，不通过降低标准"实现"）。可证明的弱化为 `P3′`。

### 16.4 P4 激活决定不可重放

- **定义**：旧 `activation_id`/决定不能被再次提交或激活。
- **前提**：严格序号 + 前序摘要链 + 签名覆盖 + 单调 epoch/sequence。
- **保证**：§8 步骤 2.1/2.2/2.6 拒绝重复序号/激活 id/前序不符；§12 拒绝旧 epoch。
- **失败条件**：删除最高记录且无水印/外部锚点（§8 阶段 5 检出，除非同域回滚）。
- **反例时序**：§17 时序 T7。
- **证据分类**：`ARCH`。
- **状态**：协议层 `ESTABLISHED`；整机回滚场景 `UNKNOWN`。

### 16.5 P5 未知密钥、未知版本 fail closed

- **定义**：未知 `key_id`/主体/版本、验签失败、解析异常一律拒绝，不降级。
- **前提**：信任根 key 状态机正确；加载器实现 fail closed。
- **保证**：§5.3、§8 步骤 2.3/2.4/2.5/2.7/2.10；§11 门控。
- **失败条件**：实现偏差（把异常当可恢复）；`DaclView` 无顺序却声称等价（§13.5）。
- **反例时序**：§17 时序 T12（未知 key）。
- **证据分类**：`ARCH`（协议层成立）；当前源码无信任根/清单（`SRC`），实现 `TODO`。
- **状态**：协议层 `ESTABLISHED`；实现 `TODO`。

### 16.6 P6 恢复不会重放历史业务请求

- **定义**：恢复后不重新执行已产生副作用的业务请求。
- **前提**：幂等键/RESULT 映射（§15.2）；水印一致性；不重放 Journal。
- **保证**：§15 全节；时序 T11（已副作用 RESULT 未持久化）。
- **失败条件**：幂等载体缺失（当前 `TODO`）；已执行但 RESULT 丢失时被误重试。
- **反例时序**：§17 时序 T11。
- **证据分类**：`ARCH`；幂等实现 `TODO`。
- **状态**：协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`（幂等键可用）；现有源码无幂等机制（`SRC`）→ 实现层 `NOT_ESTABLISHED`。

### 16.7 性质总表

| 性质 | R3.2 状态 | 是否等于 R3.1 | 备注 |
|---|---|---|---|
| P1 | 承诺模型内 ESTABLISHED；P2+ 场景 NOT_ESTABLISHED | 提升（有条件） | 不满足用户"已提交不可回退"的全局要求，诚实标注 |
| P2 | ESTABLISHED_UNDER_ASSUMPTIONS | 提升 | 决定文档绑定 |
| P3 | **NOT_ESTABLISHED** | 不变（不降级也不升级） | 原始定义保留；另立 P3′ |
| P4 | 协议层 ESTABLISHED | 提升 | 严格序号 + 前序链 |
| P5 | 协议层 ESTABLISHED / 实现 TODO | 保持 | —— |
| P6 | 协议层 ESTABLISHED_UNDER_ASSUMPTIONS / 实现 NOT_ESTABLISHED | 提升（有条件） | 依赖幂等载体 |

---

## 17. Failure Timelines（12 个完整故障时序）

每个时序含：初始状态、事件顺序、故障位置、持久化状态、恢复扫描结果、Service 行为、Executor 行为、业务副作用是否允许、最终状态。

### T1 配置提交前崩溃

- **初始状态**：`COMMITTED@v1`，ACTIVE，水印 v1。
- **事件顺序**：ADMIN 部署 v2 STAGED → 双端 VERIFY 中 → 进程崩溃。
- **故障位置**：VERIFY 阶段。
- **持久化状态**：v1 commit + 水印 v1；v2 仅 STAGED，无 commit。
- **恢复扫描结果**：§8 前缀止于 v1，水印匹配，SERVABLE@v1。
- **Service 行为**：门控通过，按 v1 服务。
- **Executor 行为**：按 v1 执行。
- **业务副作用**：允许（v1 语义内）。
- **最终状态**：ACTIVE@v1；v2 STAGED 可清理。

### T2 Commit Point 附近崩溃

- **初始状态**：`COMMITTED@v1`，水印 v1。
- **事件顺序**：v2 commit 写 `.tmp` → flush → rename → 目录 flush 中崩溃。
- **故障位置**：Commit Point 前/后。
- **持久化状态**：P0 下 rename 可见则 commit 完整；P1+ 目录项 `UNKNOWN`（§9.3）。
- **恢复扫描结果**：若 rename 未保留 → `.tmp` 被过滤，前缀止于 v1，水印 v1，SERVABLE@v1；若保留且证据 `VALID` → 前缀含 v2，水印 v2 → SERVABLE@v2；证据 `UNKNOWN` → `RECOVERY_REQUIRED`。
- **Service 行为**：SERVABLE 状态下门控通过；`RECOVERY_REQUIRED` 下拒绝。
- **Executor 行为**：同左。
- **业务副作用**：仅在 SERVABLE 且门控通过时允许；不猜测。
- **最终状态**：v1 或 v2 或 `RECOVERY_REQUIRED`，取决于证据；**不回退已提交版本**。

### T3 Commit Record 与外部见证不一致

- **初始状态**：采用 A 路径，见证计数 = n。
- **事件顺序**：commit 写入声明 witness_counter = n+1，但见证服务未确认/返回失败。
- **故障位置**：见证确认阶段。
- **持久化状态**：commit 存在但 `commit_evidence_result=UNKNOWN/INVALID`。
- **恢复扫描结果**：§8 步骤 2.10 `COMMIT_EVIDENCE_INVALID` → `RECOVERY_REQUIRED`。
- **Service 行为**：拒绝新请求。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，ADMIN 核对见证状态。

### T4 文件系统掉电回滚（服务过 v2 后 commit 丢失）

- **初始状态**：`COMMITTED@v2`，水印 v2，已服务 v2。
- **事件顺序**：v2 产生副作用 E1 → 掉电 → v2 commit 的 rename 因目录项未持久化丢失。
- **故障位置**：掉电（P2，超出默认承诺 C 的范围）。
- **持久化状态**：假设水印（与 commit 同等级）也丢失 → 本机无 v2 痕迹；若水印存活 → 水印 v2 但前缀无 v2。
- **恢复扫描结果**：水印存活 → §8 阶段 5 `WATERMARK_INCONSISTENT` → `RECOVERY_REQUIRED`（**不回退 v1**）；水印同失 → 本机 `UNKNOWN`，前缀止于 v1，但这是 `NOT_ESTABLISHED` 场景，协议要求 A 路径才覆盖。
- **Service 行为**：`RECOVERY_REQUIRED` 下拒绝；不可检测场景为已声明的保证边界外。
- **Executor 行为**：同左。
- **业务副作用**：E1 已存在；不得因回退 v1 产生重复/不一致副作用。
- **最终状态**：承诺模型内 `RECOVERY_REQUIRED`；P2 覆盖需 A 路径（§9.4）。

### T5 Service 已 ACTIVE、Executor 未 ACTIVE

- **初始状态**：双端 ACTIVE@v1。
- **事件顺序**：v2 提交完成，Service 应用 v2，Executor 应用在完成前崩溃。
- **故障位置**：Executor 应用阶段。
- **持久化状态**：commit v2 + 水印 v2；Service ACTIVE@v2；Executor ACTIVE@v1。
- **恢复扫描结果**：§8 前缀含 v2；Executor 本地实例 digest 仍是 v1 → `LOCAL_CONFIG_VALID=false`。
- **Service 行为**：`JOINT_DECISION_EFFECTIVE=false`（双端 LOCAL_ACTIVE 不齐）→ 拒绝（修复 R3.1 的 Service 单边放行）。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：协调恢复；Executor 向前应用 v2 → 双端 ACTIVE@v2。

### T6 Executor ACTIVE 后网络分区

- **初始状态**：双端 ACTIVE@v2，决定有效期剩余 Δt。
- **事件顺序**：Executor 应用 v2 后网络分区，Service 无法刷新决定。
- **故障位置**：网络分区。
- **持久化状态**：双端均有 v2 commit；决定文档存在但无法刷新。
- **恢复扫描结果**：前缀含 v2；决定在 Δt 内有效，之后 `JOINT_DECISION_EFFECTIVE=false`。
- **Service 行为**：Δt 内门控通过（`P3′`），但无法确认对端此刻 ACTIVE（P3 缺口）；Δt 后拒绝。
- **Executor 行为**：同左。
- **业务副作用**：Δt 内按 `P3′` 允许（**这是 P3 未建立的直接体现**）；Δt 后不允许。
- **最终状态**：分区持续 → fail closed；恢复通信 → 重新共同决定。

### T7 管理员配置回滚（删最高记录）

- **初始状态**：`COMMITTED@v2`，水印 v2。
- **事件顺序**：管理员删除 v2 commit（或用旧快照覆盖）。
- **故障位置**：commit 目录写权限。
- **持久化状态**：前缀止于 v1；水印 v2 仍存在（若未一并回滚）。
- **恢复扫描结果**：§8 阶段 5 `WATERMARK_INCONSISTENT` → `RECOVERY_REQUIRED`；若水印同被回滚 → 本机不可检测（`UNKNOWN`，属管理员失陷边界 §14.3）。
- **Service 行为**：可检测则拒绝；不可检测场景为已声明边界外。
- **Executor 行为**：同左。
- **业务副作用**：可检测场景不允许；不可检测场景无本地保证。
- **最终状态**：`RECOVERY_REQUIRED` 或边界外 `UNKNOWN`；**不声明已阻止管理员**。

### T8 决定后替换 STAGED 配置（TOCTOU）

- **初始状态**：双端 READY@v2，决定待签发。
- **事件顺序**：READY 后、commit 前，攻击者替换 STAGED Executor 配置为 v2′。
- **故障位置**：READY → Commit Point 之间。
- **持久化状态**：STAGED v2′；清单摘要仍指向 v2。
- **恢复扫描结果**：§10.4 步骤 6 重算 STAGED digest ≠ 清单摘要 → `RECOVERY_REQUIRED`，不提交。
- **Service 行为**：拒绝。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，重部署一致配置。

### T9 通道密钥轮换期间崩溃

- **初始状态**：Service 通道密钥 k1 ACTIVE，k2 待启用。
- **事件顺序**：信任根加入 k2、决定用 k2 签发中崩溃。
- **故障位置**：轮换中。
- **持久化状态**：信任根含 k1（ACTIVE）与 k2（状态未知）；决定可能用 k1 或 k2 签发。
- **恢复扫描结果**：若决定签名 key 状态 `UNKNOWN/REVOKED` → `ACTIVATION_VALID=false` → `RECOVERY_REQUIRED`；若 k2 ACTIVE 且验签通过 → 继续。
- **Service 行为**：不确定则拒绝。
- **Executor 行为**：同左。
- **业务副作用**：仅验签通过时允许。
- **最终状态**：一致完成 k2 启用或 `RECOVERY_REQUIRED`；轮换协议要求双阶段提交（§14.2）。

### T10 历史业务请求恢复

- **初始状态**： Journal 含历史 Entry，双端 ACTIVE@v2。
- **事件顺序**：进程重启，Replay 读取历史 Entry。
- **故障位置**：恢复阶段。
- **持久化状态**：历史 Entry 完整（单一 `verify_key`，`SRC`）。
- **恢复扫描结果**：§8 只推进配置激活，不重放业务；`journal_service.py:346` 归属检查保留。
- **Service 行为**：历史 Entry 只读验证，不触发新副作用。
- **Executor 行为**：不因历史 Entry 执行新请求。
- **业务副作用**：不允许（历史请求不得重放）。
- **最终状态**：ACTIVE@v2，历史证据保持（R-C 边界）。

### T11 已产生业务副作用但 RESULT 未持久化

- **初始状态**：请求 R1 在 v2 下已执行副作用 E1（如授权/INTENT）。
- **事件顺序**：E1 落地 → RESULT 写盘前崩溃。
- **故障位置**：RESULT 持久化前。
- **持久化状态**：水印含该 epoch；幂等键已记录"已执行"（若实现）；RESULT 缺失。
- **恢复扫描结果**：§8 前缀含 v2，水印一致；幂等检查发现 `operation_id` 已执行。
- **Service 行为**：不重放；返回既有 RESULT 或进入 `RECOVERY_REQUIRED`（§15.2）。
- **Executor 行为**：不重复执行。
- **业务副作用**：不得产生第二个 E1。
- **最终状态**：`RECOVERY_REQUIRED` 或带外核对后补偿；**禁止自动重试**（P6）。

### T12 未知密钥 / 未知版本

- **初始状态**：信任根 key_id = K1。
- **事件顺序**：清单用未知 key_id = K9 签名，配置版本低于 min_base。
- **故障位置**：VERIFY 阶段。
- **持久化状态**：v1 仍有效。
- **恢复扫描结果**：§5.3 未知 key → fail closed；§8 步骤 2.5/2.7 拒绝。
- **Service 行为**：拒绝，不升级。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，ADMIN 修正材料。

### 17.13 时序覆盖对照（任务包 §4.7 要求逐项）

| 任务包要求 | 覆盖时序 |
|---|---|
| 配置提交前崩溃 | T1 |
| Commit Point 附近崩溃 | T2 |
| Commit Record 与外部见证不一致 | T3 |
| 文件系统掉电回滚 | T4 |
| 双端激活期间一端崩溃 | T5 |
| Service 已 ACTIVE、Executor 未 ACTIVE | T5 |
| Executor ACTIVE 后网络分区 | T6 |
| 租约过期 | T6（Δt 到期） |
| 通道密钥轮换期间崩溃 | T9 |
| 管理员配置回滚 | T7 |
| 历史业务请求恢复 | T10 |
| 已产生业务副作用但 RESULT 未持久化 | T11 |

额外覆盖：T8（TOCTOU）、T12（未知 key/版本）。共 12 个完整时序。

---

## 18. R3.1 → R3.2 Change Log

| 维度 | R3.1 | R3.2 | 性质 |
|---|---|---|---|
| 提交判据 | `COMMITTED(c)` 自指不动点；§17.2/§17.4 互斥 | 独立 `min_base` + 严格序号前序链单向扫描；`effective_min` 不参与判据 | 协议级重写 |
| 历史 vs 当前 | 未区分 | `HISTORICALLY_VALID` vs `CURRENTLY_AUTHORIZED` 分离 | 新增 |
| Commit Point | 恢复时验证（非首次服务 precondition） | 明确状态机 + Commit Point + 首次副作用准入 + 水印 | 协议级重写 |
| 持久性 | "掉电只是可用性事件" | P0–P4 分级；默认 C；P2+ `NOT_ESTABLISHED` | 边界诚实化 |
| P3 / 门控 | 方案 C 可选 `PEER_ACTIVE_CONFIRMED`；Service 单边放行 | 双端必需门控 + 共同决定文档；P3 原义保留 `NOT_ESTABLISHED`；另立 P3′ | 目标不降级 |
| 租约 | 依赖未定义通道密钥 | 通道密钥/决定者入信任根；七问分析；有界陈旧性明确 | 补齐 C10 |
| ACL | "DENY 优先 = AccessCheck"错误 | MS-DTYP 按序求值 + canonical ordering 条件；`DaclView` 局限显式 | 语义更正 |
| ACL 层 | L1/L2/L3 已定义但易混 | L1 形状/AccessCheck 等价性条件明确；L2/L3 `UNKNOWN`；无实测 | 边界强化 |
| 信任根 | 7 字段（仅清单签名公钥） | 18 字段（含双向通道身份/密钥、决定者、见证） | 扩展 |
| 主体矩阵 | 11 类 | 13 类（补业务 Agent、通道密钥持有者） | 扩展 |
| 故障时序 | 10 + 4 + 12 类识别表 | 12 个完整九要素时序 + 覆盖对照 | 结构化 |
| 最终状态 | `REJECTED` | `READY_FOR_R3_2_INDEPENDENT_REVIEW`（待审） | 状态 |

> R3.1 的 `REJECTED` 结论不变；本表只描述 R3.2 相对 R3.1 的设计差异，不表示 R3.1 已通过或已被重置。

---

## 19. Unresolved Questions（未决问题）

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | Windows 目录项/rename 掉电持久性语义 | `UNKNOWN` | P1+ 保证；需实测 T-17 类 |
| Q2 | 外部单调见证服务是否部署、其可信与可用边界 | `DEPLOY-UNKNOWN` | A 路径可行性；P2/P3/P4 |
| Q3 | TPM 实际能力（NV 计数寿命、OS 失陷隔离、物理模型） | `UNKNOWN` | B 路径；需权威 TCG 规范核实，本研究未核实 |
| Q4 | `DaclView` 是否扩展为顺序保持视图 | `TODO` | L1 canonical ordering 可验证性 |
| Q5 | 真实 Windows 多账户 AccessCheck 实测结果 | `UNKNOWN` | L2/L3 |
| Q6 | 通道密钥/决定者密钥的生产保护与装配 | `DEPLOY-UNKNOWN`/`TODO` | P3′ 前提；当前 `PRODUCTION_WIRING_ABSENT`（`SRC`） |
| Q7 | 幂等键/RESULT 映射载体（Store/Journal） | `TODO` | P6 实现层 |
| Q8 | 强实时 P3 的同步屏障/共识机制可行性 | `NOT_ESTABLISHED`/`TODO` | P3 原始目标 |
| Q9 | 合法压缩算法的具体格式与见证绑定 | `DESIGN_REQUIRED` | 日志膨胀处理 |
| Q10 | 撤销状态向离线端传播机制 | `DESIGN_REQUIRED`/`UNKNOWN` | 撤销及时性 |
| Q11 | 整机快照下水印与 commit 同域同时回滚 | `UNKNOWN` | P1 边界（需 A 路径） |
| Q12 | `min_base` 由 ADMIN 带外安装的信任建立过程 | `DEPLOY-UNKNOWN` | 独立锚点可信前提 |

---

## 20. Implementation Preconditions（实现前置条件）

1. **源码/装配**：当前 `PRODUCTION_WIRING_ABSENT`（`SRC`）；`from_config_file` 无生产调用点、信任根/清单/commit/水印均不存在。实现前须先建立这些机制（`TODO`）。
2. **密码学材料**：复用 `canonical.py:13/30/80`（`SRC`）；实现信任根装载、key 状态机、双向通道密钥与决定者密钥管理（`TODO`）。
3. **确定性恢复**：实现 §8.2 伪代码并做单测（含 §8.4 全部异常情形）；`effective_min` 不得出现在判据中。
4. **持久化实测**：T-17 类（rename/目录项掉电）、T-18 类（TOCTOU）、幂等与 RESULT 持久化实测；结果未出前 P2+ `NOT_ESTABLISHED`。
5. **ACL 实测**：L1（含 canonical ordering 顺序保持视图）、L2（AccessCheck 语义）、L3（双账户真实访问）；L2/L3 未测前保持 `UNKNOWN`。
6. **外部单调（若采用 A）**：见证服务可信/可用边界独立审查；TPM 能力按权威 TCG 规范核实（当前 `UNKNOWN`）。
7. **幂等载体**：`operation_id` → RESULT 映射（§15.2）实现并测试。
8. **门控接入**：Service/Executor 所有业务入口接入 §11 门控；不得只做 Executor 侧。
9. **不解除冻结**：H1′/H2 `DESIGN_HOLD`、生产装配、R-B/R-C 均不在本阶段范围。

---

## 21. Independent Review Checklist（下一轮审查检查点）

建议下一轮独立审查优先攻击以下问题：

1. §8.2 扫描算法是否真正无循环？`effective_min` 是否出现在任何判据中？停止而非跳过是否导致可用性灾难被误判为安全？
2. §9.1 Commit Point 与 §9.2 首次副作用准入是否真正消除"服务过 v2 → 掉电 → 回退 v1"？水印与 commit 是否在同一持久边界？若同域同时回滚，是否诚实标注 `UNKNOWN`？
3. §11/§12 双端门控是否把 P3 偷换为 P3′？`JOINT_DECISION_EFFECTIVE` 是否真的不需要实时对端状态？租约窗口内对端崩溃是否仍产生不合决定副作用？
4. §13.3 AccessCheck 语义更正是否符合 MS-DTYP 2.5.3.2？canonical ordering 等价性条件是否正确？`DaclView` 无顺序时是否仍声称 L2 通过？
5. §5.2 信任根 18 字段与 §14.1–14.3 主体/失陷矩阵是否穷尽？`decided_by`、通道密钥持有者、外部见证失陷是否被建模？
6. §16 各性质状态是否诚实？P1/P3/P6 的 `NOT_ESTABLISHED` 是否被包装？`P3′` 是否被冒充 P3？
7. §17 时序是否覆盖任务包 12 项且每项九要素齐全？T4/T6/T11 的副作用/重放判定是否可操作？
8. 证据分类：全文是否把设计写成已实现、把 API 成功写成掉电持久、把 Executor 拒绝写成 Service 门控？

---

## 22. Evidence Classification and Limitations

### 22.1 本轮证据分类汇总

| 分类 | 覆盖内容 |
|---|---|
| `SRC` | §3.1 的 11 项源码事实（基线 `305a7d6`，本轮 `git show` 实读）：canonical 原语、`DaclView` 合并、owner 丢弃、规则 1 语义、`from_config_file` 参数、单一 `verify_key`、抗回滚注释、归属检查 |
| `TEST` | R3.1 既有测试断言（本文件引用但未新增/运行） |
| `TEST-RUN` | **无**；本轮未运行任何测试 |
| `ARCH` | §5–§17 全部协议设计、状态机、算法、安全性质推论 |
| `UNKNOWN` | Windows 目录项/rename 掉电语义、TPM 实际能力、见证服务可用性、L2/L3 ACL 实测、整机回滚可检测性、跨机时钟 |
| `TODO` | 信任根/清单/commit/水印/门控/幂等实现；`DaclView` 顺序扩展；密钥装配 |
| `DEPLOY-UNKNOWN` | 生产环境见证服务、TPM、密钥安装、`min_base` 带外建立、生产装配（`PRODUCTION_WIRING_ABSENT`） |

### 22.2 权威参考（本轮实际查阅）

- MS-DTYP 2.5.3.2 Access Check Algorithm Pseudocode（Microsoft Learn）
- How AccessCheck Works（Microsoft Learn，Win32/secauthz）
- Order of ACEs in a DACL（Microsoft Learn，Win32/secauthz）

> 未在本轮核实具体条款的机制（如 TCG TPM 2.0 各规范围绕 NV 单调计数器的能力边界）标 `UNKNOWN`，不编造引用。

### 22.3 最终边界声明（不得省略）

- 本轮**仅新增本文件**；未修改任何源码、测试、R3/R3.1 规范、独立审查报告；未切分支、未 reset/clean/rebase、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- R3.1 的 `REJECTED` 结论保持不变；本文件不是对 R3.1 的覆盖或翻案。
- 本文件是**设计协议**，不是实现、不是形式化证明、不是审查通过。
- **最终状态：`READY_FOR_R3_2_INDEPENDENT_REVIEW`**。不解除 H1′/H2 `DESIGN_HOLD`，不进入生产装配，不进入 R-B/R-C，不宣称生产级安全。完成后停止，等待独立审查。
