# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.2

**统一 Executor 配置信任协议规范（R3.2.2 定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_2_INDEPENDENT_REVIEW`
- **性质**：纯协议级定向设计修订；仅新增本文档一份，不修改源码、测试、R3/R3.1/R3.2/R3.2.1 规范或任何独立审查报告。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.1.md`（Blob `3f86155879b66c7ac67d55bd796eb76e26a733a9`，851 行）。R3.2.1 的独立核查结论（本任务包给出）要求修订 C7-B / P6 / C7-A / C10，并降低 C8/P3′ 的过度声明风险。
- **仓库基线**：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，BASE `10d5fa3096a31e90c87f06a1666ef4b417b2837f`，parent `b5cc12a2553f9fcf97c89ea3e010f48e691637a9`。
- **R-A2 历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有 `SRC` 均经 `git show 305a7d6:<path>` 本轮实际读取，未用当前 HEAD 替代）。
- **证据等级**：`SRC` 源码事实 / `ARCH` 协议设计与逻辑推论 / `TEST` 测试源码断言 / `TEST-RUN` 实际运行结果（**本轮无**）/ `UNKNOWN` 缺证据 / `TODO` 未来实现 / `DEPLOY-UNKNOWN` 生产或外部系统未验证。

> **边界声明（先行）**：本文件是设计协议，不是实现，不是形式化证明，不是审查通过。完成本文件仅表示可进入下一轮独立设计审查。**不**代表 R3.2.2 已通过独立审查，**不**代表 H1′/H2 `DESIGN_HOLD` 已解除，**不**代表协议已实现、达到生产安全或具备 exactly-once 能力。

---

## 0. 执行摘要

### 0.1 本轮核心转向：拆开两个不同的安全问题

上一轮 R3.2.1 试图用"单一 Journal 记录同时承载 commit 与 served 授权"（`one append = atomic record`）解决配置提交与恢复一致性，并把 P6 挂在其上。本轮独立核查指出该做法把两个不同的安全问题混为一个原子性假设。R3.2.2 明确拆开：

| 安全问题 | 对象 | 关注点 | 本轮处理 |
|---|---|---|---|
| **C7-B** | 配置提交记录 | 授权配置版本在写入、同步、校验、恢复、并发约束下可恢复到哪个一致状态 | §4–§6：完整记录格式、写入者互斥、确定性恢复、Commit Point、D-P0–D-P4 |
| **P6** | 业务副作用记录 | 副作用发生后如何避免重复执行或错误恢复（INTENT/副作用/RESULT/Receipt/外部系统） | §7–§8：独立执行模型、12 崩溃窗口、三种执行保证、四方案比较、P6-A/B/C/D 分层 |

两者**联合设计**（配置授权是副作用准入的前置，§6.5），但**不混为一个原子性假设**：C7-B 的一致性不推出 P6 的业务副作用 exactly-once；P6 的幂等机制也不弥补 C7-B 的持久性缺口。

### 0.2 五项修订裁决（先给结论）

| 项 | 问题 | R3.2.2 修订 | 诚实状态 |
|---|---|---|---|
| **C7-B** | R3.2.1 未审查 `one append = atomic record`，把 append/flush/rename 成功暗示为记录原子与持久 | 明确区分逻辑记录完整性/单次写完成/进程崩溃可恢复/OS 崩溃可恢复/断电可恢复/快照可检测 6 层（§4.1）；完整记录格式（magic/version/type/length/seq/prev/payload/digest/commit marker，§4.2）；单写者模型（§5.1）；完整恢复伪代码（§5.3）；唯一 Commit Point（§6.4）；D-P0–D-P4（§6.4） | 记录级完整性在 D-P0 内 `ARCH` 可达；D-P1/D-P2 持久性 `UNKNOWN`/`NOT_ESTABLISHED`；D-P3/D-P4 `NOT_ESTABLISHED` |
| **P6** | R3.2.1 用单一 P6 状态掩盖不同保证，"无幂等机制"表述与源码不符 | 以 `305a7d6` 源码为准核对（§7.5）；分 P6-A/B/C/D 四层（§7.6）；12 崩溃窗口（§8.1）；三种执行保证严格区分（§7.3）；四方案比较（§7.4）；D 模型 `OUTCOME_UNKNOWN` + 禁自动 redispatch | P6-A `SRC`/`TEST` 支持但实现 `TODO`；P6-B `SRC` 部分支持；**P6-C `EXACTLY_ONCE_NOT_ESTABLISHED`**；P6-D `ARCH` 部分支持 |
| **C7-A** | R3.2.1 伪代码 `activation_id <= last_activation` 但 `activation_id` 声明为 `integer/string`，类型不一致；并发快照仅凭两次目录枚举 | 拆 `activation_id`（opaque UUID/string）、`activation_sequence`（严格整数）、`config_version`（配置整数）三类（§9.1）；重审 10 类情形并给类型一致完整伪代码（§9.2–§9.3）；并发快照语义显式选 `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`（§9.4） | 扫描算法 `ARCH` 类型一致；快照原子性 `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` |
| **C10** | R3.2.1 伪代码用 `config_version` 却未纳入 Schema；`served_authorization` 作为嵌套对象未展开 | `config_version` 纳入 E2 Activation State（§10.1）；展开 `served_authorization` 11 个内部字段（§10.2）；完整 Schema 矩阵 + 叶子字段重统计（§10.3–§10.4） | 分层定义 `ARCH`；安装保护 `DEPLOY-UNKNOWN` |
| **C8/P3′** | R3.2.1 把 P3′ 标为 `ESTABLISHED_UNDER_ASSUMPTIONS`，缺实现部署验证 | P3 保持 `NOT_ESTABLISHED`；**P3′ 降级为 `DESIGN_CANDIDATE`**（§11），并列出 10 项若要恢复该状态必须严格定义的要素 | P3 `NOT_ESTABLISHED`；P3′ `DESIGN_CANDIDATE` |

### 0.3 用户两个特别强调原则的落实
1. **不保 exactly-once 而牺牲诚实性**：本轮以源码 `journal_backed_executor.py` 原文为据——"No G1b / exactly-once / execution-truth claims. Journal is a trusted recorder, not an execution-proof oracle"（`SRC`）。P6-C 明确 `EXACTLY_ONCE_NOT_ESTABLISHED`；D 模型 `OUTCOME_UNKNOWN` 是合理安全状态，禁止包装（§7.3/§7.4）。
2. **不偷换持久性概念**：进程崩溃后可扫描出完整记录 ≠ OS 崩溃/断电后能恢复相同记录。全文用 `D-P0`–`D-P4` 分离故障模型，`append`/`flush`/`rename`/DB commit 成功均不写成掉电持久（§4.1/§6.4）。

### 0.4 审查发现 → 修订位置映射表（任务包 §3）

| 发现 | R3.2.1 位置 | 根本问题 | R3.2.2 位置 | 验收 |
|---|---|---|---|---|
| C7-B | §5.3（第 316–332 行） | `one append = atomic record` 未审查；记录格式仅"一行 JSON+换行"；无并发/恢复细节 | §4（记录格式）、§5（写入并发与恢复）、§6（Commit Point 与 D-P0–D-P4） | 逐字段格式校验、恢复伪代码、6 层保证区分 |
| P6 | §5.5/§9（第 348–363/596 行） | 单一 P6 状态；"无幂等机制"与源码不符；未分 A/B/C/D | §7（执行模型/保证/方案/P6 分层）、§8（12 崩溃窗口矩阵） | 源码核对、12 窗口、三种保证、四方案 |
| C7-A | §4.5（第 235 行） | `activation_id` 类型不一致（int/string 却 `<=` 比较）；双扫描快照未证明 | §9（三类标识/10 情形/完整伪代码/快照语义） | 类型合法、10 情形、快照状态裁决 |
| C10 | §8.3/§8.5（第 512/541 行） | `config_version` 未入 Schema；`served_authorization` 未展开 | §10（config_version 归层、11 嵌套字段、Schema 矩阵、重统计） | 字段归层有理由、嵌套展开、无重复计数 |
| C8 | §6.1/§6.4（第 393/422 行） | P3′ `ESTABLISHED_UNDER_ASSUMPTIONS` 缺实现部署验证 | §11（P3 保持 NOT、P3′ 降 DESIGN_CANDIDATE + 10 项要素） | P3 未改写、P3′ 已降级 |

---

## 1. Scope and Non-goals

### 1.1 范围内
- C7-B：Journal 记录格式（§4）、写入并发与恢复协议（§5）、Commit Point 与持久性故障模型 D-P0–D-P4（§6）。
- P6：业务执行模型（§7.1）、12 崩溃窗口（§7.2/§8）、三种执行保证（§7.3）、四方案比较与主/降级方案（§7.4）、R5 源码对齐（§7.5）、P6-A/B/C/D 分层裁决（§7.6）。
- C7-A：三类标识拆分与类型一致扫描（§9）。
- C10：config_version 归层与 served_authorization 展开与 Schema 矩阵（§10）。
- C8/P3′ 降级（§11）、C9 保持（§12）、性质表（§13）、综合故障时序（§14）、差异表（§15）、未决问题（§16）、审查清单（§17）。

### 1.2 范围外
| 项 | 状态 |
|---|---|
| `src/`/`tests/`、生产装配、外部副作用系统集成 | 禁止；本阶段唯一新增文件为本文档 |
| R3.2.1 及历史规范、审查报告 | 禁止修改，Blob 不变 |
| 真实 exactly-once 实现 / 外部幂等接口虚构 | 禁止；D 模型 `OUTCOME_UNKNOWN` |
| 真实 Windows 多账户 AccessCheck 实测、TPM/见证实现 | `UNKNOWN`/`TODO`；本轮无 `TEST-RUN` |
| 解除 H1′/H2、进入 R-B/R-C、宣称生产安全 | 明确不宣称 |

---

## 2. 证据分类与系统模型

### 2.1 证据分类（全文强制）
| 等级 | 含义 | 约束 |
|---|---|---|
| `SRC` | 固定基线 `305a7d6` 源码事实 | 仅用于 §3 表；设计对象（记录格式/commit/binding/租约）不得标 `SRC` |
| `ARCH` | 协议设计与逻辑推导 | 不是实现，不是形式化证明 |
| `TEST` | 测试源码断言存在 | 本轮未新增/运行；引用须注明来源 |
| `TEST-RUN` | 实际运行结果 | **本轮无** |
| `UNKNOWN` | 当前无法确认 | Windows/掉电语义、外部系统能力、快照可检测性 |
| `TODO` | 未来实现或验证 | commit/journal/门控/幂等实现、顺序扩展 |
| `DEPLOY-UNKNOWN` | 生产或外部系统未验证 | 见证/TPM/密钥安装、外部副作用幂等与查询能力 |

**硬规则**：不把设计写成实现；不把 `TEST` 写成 `TEST-RUN`；不把 `append`/`flush`/`rename`/DB commit 成功写成掉电持久；不把 signed Journal 存在写成 exactly-once；不把 `P3′` 写成 `P3`；不把外部系统假设写成已有能力；不把 Workbuddy 旧报告当独立证据。

### 2.2 系统模型（三方 + 双存储 + 外部副作用）
- **三方**：配置管理员（ADMIN/决定者）、Service、Executor；外部业务副作用系统（可能支持/不支持幂等与查询）。
- **双存储**：配置 Commit Journal（本轮 §4–§6 对象，append-only）与业务 Journal/ExecutionStore（R5 已有，`SRC` §7.5）。二者**不做跨存储原子假设**。
- **信任边界**：本机软件不抵抗 OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（`SRC`：`journal.py:36-43`）。

---

## 3. 固定源码事实（基线 `305a7d6`，本轮 `git show` 实读，`SRC`）

| # | 符号 / 位置 | 事实 | 等级 |
|---|---|---|---|
| S1 | `canonical.py` `canonical_json_bytes`/`digest`/`verify_signature` | `sort_keys=True, separators=(",", ":")`；`digest="sha256:"+hex`；Ed25519 验签（非 digest 原语） | `SRC` |
| S2 | `journal.py:1-60` 不变量头 | 单一全局无缺口严格递增 `seq`；`prev_digest` 链；每条 Ed25519 `entry_signature` + checkpoint；`verify_integrity` 重算全部 digest/签名、seq 连续、prev 链、phase 顺序（INTENT before RESULT）、checkpoint→head 绑定、helper column 与 signed entry_json 一致 | `SRC` |
| S3 | `journal.py:36-43` 抗回滚边界 | "separate file + separate key" 仅组件隔离并检测 in-place tampering；**不证明抗回滚**（同域同文件系统/备份域）；真正抗回滚需独立信任域，是部署要求 | `SRC` |
| S4 | `journal.py:47-50/88-90/146-193` 冻结编码 | INTENT payload_digest=`canonical_digest("e1-journal-intent-v1",{operation_id,binding_digest,executor_id})`；RESULT=`canonical_digest("e1-result-envelope-v1|v2",{...})`；phase∈{INTENT,RESULT} | `SRC` |
| S5 | `journal.py:279-360/402-436` append 与身份硬化 | 外层 `operation_id` 必须等于 envelope 内 `operation_id`；RESULT 的 `executor_id` 从 **signed INTENT entry_json** 继承并复验，非无符号 helper column；append 按最大 signed seq 选 tail，防重复 signed seq（fork） | `SRC` |
| S6 | `journal.py:497-590` entries_from/verify_entry | 读路径按 signed seq 过滤排序、helper seq 交叉校验；`_verify_entry` 复验字段集、seq 类型、phase、digest、operation_id 绑定、envelope→payload_digest、entry_digest、签名 | `SRC` |
| S7 | `journal_idempotency.py` 全文 | 幂等键=`(operation_id, phase)`；同键同 payload→返回原 Entry（不 append）；同键异 payload→`IdempotencyConflict`；双层权威：持久 fast index（SQLite `BEGIN IMMEDIATE` 服务端序列化）+ signed Journal 权威回退（`find_signed_entry` 复验）；append 成功索引丢失时降级为正确幂等重放 | `SRC` |
| S8 | `journal_backed_executor.py:1-32` 不变量 | A1 写锁在**真实 ExecutionStore DB**（`write_transaction()`），`BEGIN IMMEDIATE` 覆盖 dedup/query/G2/INTENT/dispatch/RESULT/local commit；Journal RESULT 经 `before_store_commit` 回调在原 Receipt 签名后、本地行提交前追加；G2 replay seq-by-seq（prev/checkpoint/INTENT-RESULT）无 dispatch 直至追平；身份重派生 C4 | `SRC` |
| S9 | `journal_backed_executor.py:20-30` 边界声明 | **"No G1b / exactly-once / execution-truth claims. Journal is a trusted recorder, not an execution-proof oracle"**；**"Cross-store atomicity is NOT claimed: RESULT-then-local-commit failure is a Saga window"**；Recovery 返回原签名 Receipt、NEVER re-sign | `SRC` |
| S10 | `journal_backed_executor.py:203-294/315-370` cursor 与恢复 | 全局 sync cursor 单调、已应用 seq 的 checkpoint digest 不可变；空 digest 对已应用 seq>0 fail closed；本地 cursor 超前 authority 无同 seq 证据 → 拒绝；`recover_result_from_entry` 复验 signed RESULT（phase/operation_id/envelope digest/receipt） | `SRC` |
| S11 | `journal_fileacl.py:149-163/read_dacl` | `DaclView` 不保留 ACE 顺序；NULL DACL→`Everyone:GENERIC_ALL`；丢弃 owner、不检查 PROTECTED_DACL | `SRC` |
| S12 | `journal_service.py` `_get_entries_from` | 验签后 `_require_entry_owner` 归属检查，异属整次 `READ_FORBIDDEN`，不返回过滤子集 | `SRC` |
| S13 | `e1_receipts.py` `verify_e1_transition_receipt` | D11 Receipt 字段集固定；Coordinator Ed25519 签名（`RECEIPT_SIGN_DOMAIN`）；验签绑定 `expected_operation_id`/`expected_binding_digest`；Receipt 含 `operation_id`/`binding_digest`/`state_version` 等 | `SRC` |

> **对 R3.2.1 的更正**：R3.2.1 §9 称"现有源码无幂等机制"与 S7 不符；`305a7d6` 已实现持久内容敏感幂等（`journal_idempotency.py`）。本轮据 S7/S8/S9 重做 P6 裁决（§7.6）。

**不可证明边界**：本机不抵抗快照/管理员回滚（S3）；本地文件 API 成功不等于掉电持久；signed Journal/幂等索引不等于外部业务副作用 exactly-once（S9）。

---

## 4. C7-B：完整 Journal 记录格式（任务包 A2）

### 4.1 重新审查 `one append = atomic record`（A1）

R3.2.1 把"单条记录 = commit 单元 = served 单元"作为前提，隐含 `one append = atomic record`。本轮**不先验接受**，严格区分六层：

| 层 | 命题 | R3.2.2 裁决 |
|---|---|---|
| 1 逻辑记录完整性 | 记录有明确起止边界与自校验摘要，读者可判定"读到的是完整一条" | `ARCH` 可达：**前提是格式为长度前缀 + 起止标记 + digest**（§4.2），而非仅靠换行/JSON 解析成功 |
| 2 单次写调用完成 | 一次 `WriteFile` 返回成功 | `SRC`/`UNKNOWN`：仅表示数据交给 OS，不保证完整记录、不保证顺序、不保证持久 |
| 3 进程崩溃后可恢复 | 进程死后 OS 仍在，已写字节可读 | `ARCH` 条件可达：需层 1 格式 + 写者互斥 + 恢复扫描（§5.3） |
| 4 OS 崩溃后可恢复 | OS 重启后记录仍在 | `UNKNOWN`：依赖 `FlushFileBuffers`/目录项语义（未实测），不声称 |
| 5 断电后可恢复 | 固件/控制器缓存丢失后记录仍在 | `NOT_ESTABLISHED`：需 FUA + 目录项落盘 + 电源故障实测，本轮无 |
| 6 快照回滚后可检测 | 整机回退到旧状态能被发现 | `NOT_ESTABLISHED`（本机）：本机无独立痕迹，须外部见证（`DEPLOY-UNKNOWN`） |

**不得等同**：append 成功、flush 成功、文件句柄关闭、rename 成功、DB 事务提交，均≠记录原子，更≠掉电持久。

### 4.2 完整记录格式（A2）

主方案记录采用**长度前缀二进制帧**（非"一行 JSON + 换行"）；payload 内部用 canonical JSON（`canonical_json_bytes`，S1）。

| 字段 | 类型 | 编码 | 长度/上限 | 摘要覆盖 | 参与签名 | 恢复用途 |
|---|---|---|---|---|---|---|
| `magic` | bytes4 | ASCII `"IAM1"` | 固定 4 | 否（本身是识别符） | 否 | 识别记录起点/未知版本 |
| `version` | uint16 | big-endian | 固定 2 | 是 | 否（在 digest 外但校验） | 未知版本判定 |
| `record_type` | uint8 | enum（1=COMMIT, 2=WITNESS_ACK） | 固定 1 | 是 | 否 | 未知 record_type 判定 |
| `record_length` | uint32 | big-endian | 固定 4；≤ `MAX_RECORD_LEN`（建议 1 MiB，配置常量） | 是（作为帧头一部分） | 否 | 边界校验、长度上限、残缺检测 |
| `sequence` | uint64 | big-endian | 固定 8 | 是 | 是（payload 内含） | 单调性、缺口检测 |
| `previous_record_digest` | bytes32 | raw SHA-256 | 固定 32 | 不覆盖自身（前序链字段） | 是 | 前序链分叉检测 |
| `payload` | bytes | canonical JSON UTF-8 | `record_length` 扣除固定头/尾 | 是（payload_digest 覆盖） | 是（作为 payload 内容） | 承载 commit/served 字段 |
| `payload_digest` | bytes32 | raw SHA-256 | 固定 32 | 否（是 payload 的摘要） | 否 | payload 完整性 |
| `record_digest` | bytes32 | raw SHA-256 | 固定 32 | 否（是整帧摘要） | 否 | 记录身份、去重、前序链 |
| `commit_marker` | bytes8 | ASCII `"CMT\x00END!"` | 固定 8 | 是 | 否 | 完整性终止标记 |
| `signature_b64` | bytes（变长） | canonical JSON 内的 base64 字段 | 由 payload 长度约束 | 否 | 是（对 record_digest 签名） | 认证来源 |

**摘要定义**（`ARCH`）：
```
record_digest = SHA256(magic || version || record_type || record_length ||
                       sequence || previous_record_digest || payload || payload_digest || commit_marker)
payload_digest = SHA256(canonical_json_bytes(payload))
signature     = Ed25519(actor_key, canonical_json_bytes({domain:"iam-commit-record-v1", record_digest: hex}))
```

**完整记录判定**（必须同时满足）：magic 匹配、version 已知、record_type 已知、`record_length ≤ MAX_RECORD_LEN`、读到恰好 `record_length` 字节、`commit_marker` 精确匹配、`payload_digest == SHA256(payload)`、`record_digest` 与重算一致、签名验过。**不得**仅凭换行符或 JSON 解析成功判定完整。

### 4.3 异常记录分类（A2）

| 异常 | 判定条件 | 恢复处理 |
|---|---|---|
| 不完整头部 | 剩余字节 < 固定头长（4+2+1+4+8+32=51） | 若为文件尾部 → `TAIL_PARTIAL`；若中间还有后续 magic → `MID_CORRUPTION` → `RECOVERY_REQUIRED` |
| 不完整 payload | 声明 `record_length` 但可读字节不足 | `TAIL_PARTIAL`（尾部）或 `MID_CORRUPTION`（中间） |
| 不完整终止标记 | 尾部缺 `commit_marker` | `TAIL_PARTIAL`/`MID_CORRUPTION` |
| digest 不匹配 | `payload_digest`/`record_digest` 重算不符 | `RECORD_DIGEST_MISMATCH` → `RECOVERY_REQUIRED` |
| 未知版本 | `version` 不在支持集 | `UNKNOWN_VERSION` → `RECOVERY_REQUIRED`（不跳过） |
| 未知 record_type | `record_type` 不在枚举 | `UNKNOWN_RECORD_TYPE` → `RECOVERY_REQUIRED` |
| 重复 sequence | 两条记录 `sequence` 相同 | `DUP_SEQUENCE`（§5.3 输入阶段） |
| 相同 sequence 不同内容 | 同 `sequence`、`record_digest` 不同 | `FORK_AT_SEQUENCE` → `RECOVERY_REQUIRED`（禁止选最长分支） |
| previous digest 分叉 | 同 `expected_seq` 位置出现不同 `previous_record_digest` | `PREV_DIGEST_FORK` → `RECOVERY_REQUIRED` |

> 关键纪律：中间损坏与尾部残缺必须区分。尾部残缺按 §5.3 作为"未完成写入"处理（前提：之后无业务副作用证据）；中间损坏一律 `RECOVERY_REQUIRED`，不自动跳过。

---

## 5. C7-B：写入并发与恢复协议（任务包 A3/A4）

### 5.1 单写者模型（A3）

| 要素 | 定义 | 状态 |
|---|---|---|
| 写入权持有者 | 唯一配置激活主体（deployment 内一个逻辑 writer；由 ADMIN 决定者指定） | `ARCH`；生产装配 `DEPLOY-UNKNOWN` |
| 写入锁范围 | 从"选 tail（最大 signed sequence）"到"完整帧 append + flush + 索引/见证更新"的临界区 | `ARCH` |
| 锁获得/释放 | 采用显式 writer 锁文件（独占创建）+ 锁内记录 `generation`；正常路径释放；异常由 §5.2 恢复 | `UNKNOWN`（Windows 具体句柄/共享模式未实测）；本机锁不防恶意管理员（S3） |
| 进程崩溃后锁恢复 | 锁文件含 owner PID + `generation`；重启检测 stale owner（PID 不存在）→ 需 ADMIN 或见证确认后接管，不自动丢弃锁 | `ARCH`/`TODO` |
| 多 Service 实例 | 只允许一个 writer；其他实例为 reader；若出现两个 writer 争用 → 第二个获取锁失败即 fail closed，不得各自 append | `ARCH`；实例发现机制 `TODO` |
| 扫描期间写入 | 扫描取固定 `end_offset`/generation（§9.4 快照语义）；扫描期间写入被锁阻塞或记录为"扫描后 generation"；扫描只读快照终点之前的帧 | `ARCH`；`SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`（§9.4） |
| generation/snapshot 标识 | 每帧含 `sequence`；文件级维护 `generation`（单调递增，ADMIN 重部署重置需带外确认）用于识别整机回滚 | `ARCH`；本机 generation 回滚不可检测（S3） |

**禁止**：假设 `LockFileEx`/文件锁能防御恶意管理员或整机快照回滚；假设多个 Service 实例各自 append 不冲突。当前 Windows 文件 API 能否提供所需锁语义标 `UNKNOWN`/`TODO`。

### 5.2 写入协议（ARCH）

```
WRITE(commit_payload):
  1. acquire_writer_lock(generation)         # 失败 -> fail closed
  2. tail = scan_last_valid_record()          # 按 §5.3，取最大 signed sequence
  3. seq = tail.sequence + 1
  4. prev = tail.record_digest
  5. frame = build_frame(seq, prev, payload)  # §4.2
  6. append(frame)                            # 单次写调用，不假设原子
  7. flush(frame)                             # 不假设掉电持久（§4.1 层 4/5）
  8. verify_frame_readback(frame)             # 读回比对 record_digest，失败 -> RECOVERY_REQUIRED
  9. release_writer_lock()
```

- 步骤 8 读回校验是必要条件而非充分：它检测"写调用返回但字节不符"，不检测掉电后是否保留。
- 重复提交幂等：若 `payload` 的 `activation_id` 与 tail 相同且 `record_digest` 相同 → 幂等成功（不重复 append）；`activation_id` 相同但 digest 不同 → `ACTIVATION_REUSE` → `RECOVERY_REQUIRED`。

### 5.3 完整恢复伪代码（A4）

```python
def recover_commit(trust_root, journal_bytes, side_effect_evidence):
    # ---------- 1. 固定可信起点 ----------
    if not trust_root_ok(trust_root):                 return RR("TRUST_ROOT")
    frames = parse_frames(journal_bytes)              # 严格按 §4.2 长度前缀切帧

    # ---------- 2/3/4/5. 逐帧边界/长度/编码/摘要/完整记录 ----------
    parsed, tail_partial = [], False
    for i, fr in enumerate(frames):
        cls = classify_frame(fr)                      # §4.3
        if cls == "TAIL_PARTIAL":
            tail_partial = True; break                # 仅允许在文件最末
        if cls in ("MID_CORRUPTION", "UNKNOWN_VERSION", "UNKNOWN_RECORD_TYPE",
                   "RECORD_DIGEST_MISMATCH", "PAYLOAD_DIGEST_MISMATCH"):
            return RR(cls)                            # 中间损坏/异常不跳过
        parsed.append(fr)

    # ---------- 6. 尾部残缺后的额外字节检查 ----------
    if tail_partial and any_nonpadding_after(frames[-1]):
        return RR("BYTES_AFTER_TAIL_PARTIAL")

    # ---------- 输入阶段：sequence 单调 / 分叉 / 重复（§4.3） ----------
    seen_seq, seen_activation = {}, {}
    for fr in parsed:
        if fr.sequence in seen_seq:
            if seen_seq[fr.sequence].record_digest != fr.record_digest:
                return RR("FORK_AT_SEQUENCE")
            continue                                  # 同 seq 同 digest 冗余去重
        seen_seq[fr.sequence] = fr
        if fr.activation_id in seen_activation and \
           seen_activation[fr.activation_id].record_digest != fr.record_digest:
            return RR("ACTIVATION_REUSE")
        seen_activation[fr.activation_id] = fr
    ordered = sorted(seen_seq.values(), key=lambda f: f.sequence)   # 全序，不用目录枚举

    # ---------- 7/9. 从创世逐条验证摘要链与 sequence 单调 ----------
    valid_prefix = []
    expected_seq = 1
    prev_digest = GENESIS_DIGEST(trust_root)
    last_act_seq = 0
    last_config_version = trust_root.min_base - 1
    seen_ci_for_version = {}
    for fr in ordered:
        if fr.sequence != expected_seq:               return RR("SEQ_GAP_OR_REORDER")   # 9
        if fr.previous_record_digest != prev_digest:  return RR("PREV_DIGEST_MISMATCH") # 8
        if not signature_valid(fr, trust_root):       return RR("SIGNATURE_INVALID")
        if fr.activation_sequence <= last_act_seq:    return RR("ACTIVATION_SEQ_NOT_MONOTONIC")
        if fr.config_version < trust_root.min_base:   return RR("VERSION_BELOW_BASE")
        if fr.config_version < last_config_version:   return RR("VERSION_REGRESSION")
        ci = config_content_identity(fr.payload)      # (service, executor, manifest digest)
        if fr.config_version in seen_ci_for_version and \
           seen_ci_for_version[fr.config_version] != ci:
            return RR("FORK_SAME_VERSION")            # 同版本不同配置
        # （同版本同内容不同 activation_id -> 合法重新激活，纳入前缀）
        valid_prefix.append(fr)
        seen_ci_for_version[fr.config_version] = ci
        expected_seq += 1
        prev_digest = fr.record_digest
        last_act_seq = fr.activation_sequence
        last_config_version = fr.config_version

    # ---------- 10/11. 确定最后可信 commit 与已服务版本 ----------
    current = valid_prefix[-1] if valid_prefix else None
    if current is None:
        return RecoveryResult(READY=False, state="RECOVERY_REQUIRED", reason="NO_VALID_COMMIT")
    if is_revoked(current, trust_root):               return RR("CURRENT_REVOKED")

    # 尾部残缺但无后续业务证据：视为未完成写入（不自动视为"什么都没发生"）
    if tail_partial:
        if side_effect_evidence.is_for_version(current.config_version):
            return RR("TAIL_PARTIAL_WITH_SIDE_EFFECT")   # 已服务版本存在残缺尾 -> 必须人工核对
        # 无副作用证据：保留 current，标记 TAIL_PARTIAL_OBSERVED（供 §14 时序）
        return RecoveryResult(READY=True, current=current, note="TAIL_PARTIAL_OBSERVED")

    # ---------- 12. 决定 READY / RECOVERY_REQUIRED ----------
    return RecoveryResult(READY=True, current=current, valid_prefix=valid_prefix, state="ACTIVE")
```

**禁止项落实**：不自动跳过中间损坏（步骤 4 直接 `RR`）；不选最长分支（`FORK_AT_SEQUENCE` 直接 `RR`）；不只按最大 sequence 决定状态（需前缀链 + 签名 + 内容等价全过）；不把尾部截断自动视为"未发生任何副作用"（步骤 11 检查 `side_effect_evidence`，有证据则 `RR`）。

### 5.4 不同故障模型的独立恢复结果（A4）

| 故障模型 | 恢复结果 | 说明 |
|---|---|---|
| D-P0 进程崩溃（写中） | 尾部残缺帧；无副作用证据 → 保留 last valid commit + `TAIL_PARTIAL_OBSERVED`；有副作用证据 → `RECOVERY_REQUIRED` | 进程崩溃不损坏已 flush 完整帧 |
| D-P0 进程崩溃（写后） | 完整帧在，前缀含新 commit → `READY@新版本` | 前提 §4.1 层 3 成立 |
| D-P1 OS 崩溃 | 依赖 flush/目录项语义（`UNKNOWN`）；帧可能完好或缺失 → 缺失且无副作用证据则前缀止于旧版，本机不可区分 | 不声称保证 |
| D-P2 断电 | 同 D-P1 但更弱；`NOT_ESTABLISHED` | 需 FUA + 实测 |
| D-P3 快照/管理员回滚 | 本机无痕迹，前缀止于旧版；`NOT_ESTABLISHED`，须外部见证 | S3 |
| D-P4 见证失效/冲突 | 见证 ack 缺失或计数冲突 → `RECOVERY_REQUIRED`（如采用见证路径） | `DEPLOY-UNKNOWN` |

---

## 6. Commit Point 与持久性故障模型（任务包 A5/A6）

### 6.1 Commit Point 唯一定义（A5）

**Commit Point** = 记录通过 §5.3 恢复扫描所需的全部条件在本机成立之时：帧完整（§4.2 全部校验）、`record_digest`/`payload_digest` 自洽、签名有效、前序链接续、写入读回校验通过（§5.2 步骤 8），且达到承诺持久等级（按 D-P 模型声明）。

### 6.2 Commit Point 之前的准入（A5 逐问）

| 问题 | 回答 |
|---|---|
| commit record 写入前是否允许激活 | **否**。无 commit 记录，配置未授权，门控拒绝 |
| 写入后但未达持久承诺是否允许激活 | **否**。未达承诺等级不得进入 ACTIVATING（否则违反 §4.1 层 4/5 的诚实边界） |
| 扫描验证完成前是否允许激活 | **否**。本地快验/读回通过≠完整扫描验证；必须过 §5.3 全前缀扫描 |
| `served_authorization` 是否属于同一提交记录 | 是（作为 payload 内字段），但其**字段展开**按 §10.2，且它只表示"授权服务"，不表示"副作用已发生" |
| 第一次业务请求何时允许进入执行边界 | Commit Point 完成 ∧ 双端 §11 门控通过 ∧ config 实例不可变快照校验通过（R3.2 §10.5），三者全满足 |
| 记录状态不确定时是否必须停止服务 | **是**。任何 `RR(...)` 或 `UNKNOWN` 证据 → 拒绝服务，进入 `RECOVERY_REQUIRED` |

> 不能用"同一原子边界"代替以上具体协议。

### 6.3 副作用准入与 C7-B/P6 的联合边界

- C7-B 的 Commit Point 只保证"配置版本已授权且可恢复验证到承诺等级"，它是业务副作用准入的**必要前置**（§6.2 第 5 问），但**不**保证副作用 exactly-once（那是 P6，§7）。
- 一旦首次副作用发生（P6 的 INTENT/外部副作用），C7-B 记录必须在承诺模型内已持久化；若之后恢复发现记录缺失且状态不确定 → `RECOVERY_REQUIRED`，不回退旧版本继续服务（D-P0 内可保证；D-P1+ `NOT_ESTABLISHED`）。

### 6.4 D-P0–D-P4 持久性故障模型（A6）

> **命名纪律**：持久性故障等级统一用 `D-P0`–`D-P4`，安全性质用 `P1`–`P6`（含 P3′、P6-A/B/C/D），二者不得混淆。

| 级别 | 故障模型 | 假设 | 具体保证（`ARCH`/`SRC`） | 不保证 | 可检测异常 | 恢复方式 | 是否允许继续服务 | 证据 |
|---|---|---|---|---|---|---|---|---|
| **D-P0** | 进程崩溃 | OS 正常，页缓存保留 | 已 flush 完整帧可读；§5.3 前缀重建；单写者锁 stale 可识别 | 内存未落盘状态；进程死亡瞬间的半帧（按尾部残缺处理） | 尾部残缺、读回不符、锁 stale | 取 last valid commit；半帧按 §5.3 步骤 11 | **允许**（门控通过后） | `ARCH` |
| **D-P1** | OS 崩溃/正常重启 | 磁盘固件缓存保留；目录项语义依赖 OS | 若 `FlushFileBuffers(file)` 成功，帧内容预期保留（`UNKNOWN`，未实测） | 目录项持久化、未 flush 写入 | 重启扫描；缺帧且无副作用证据则本机不可区分 | 扫描一致则服务；不一致 `RECOVERY_REQUIRED` | 条件允许（不声称保证） | `UNKNOWN` |
| **D-P2** | 突然断电 | 固件/控制器写缓存可能丢失 | 仅当 FUA + 强制刷 + 目录项落盘 + 电源故障实测通过才成立（本轮无） | 一般本地写入的掉电持久性 | 本机无法证明 | 不承诺；不可检测则边界外 | **不作为承诺**（`NOT_ESTABLISHED`） | `UNKNOWN` |
| **D-P3** | 本地快照/管理员回滚 | 攻击者可恢复整机快照或回滚文件 | 本机无保证（S3 明确不证明抗回滚） | 已提交版本不可回退；曾服务版本痕迹 | 本机无独立痕迹，不可检测 | 须外部见证或带外核对 | **不作为承诺**（`NOT_ESTABLISHED`） | `SRC`+`UNKNOWN` |
| **D-P4** | 外部见证不可用/失陷/冲突 | 采用见证路径时 | 见证可信时可在 D-P3 检出回滚 | 见证本身失陷/网络分区不可用 | 见证计数/签名可部分检出 | 切备用见证/停机；`RECOVERY_REQUIRED` | 见证不可用时 fail closed | `DEPLOY-UNKNOWN` |

**API 成功 ≠ 持久性**：`WriteFile`/`FlushFileBuffers`/`CloseHandle`/`rename`/SQLite `COMMIT` 成功均不等于掉电持久（S3 + §4.1）。

---

---

## 7. P6：业务副作用与恢复协议（任务包核心 B，独立审查）

### 7.1 业务执行模型（B1）

| 对象 | 创建者 | 持久化位置 | 信任边界 |
|---|---|---|---|
| Agent 请求 | 普通业务 Agent（信任域外输入） | 传输中，不持久 | 不可信；须过 Service/Executor 门控 |
| `operation_id` | 请求发起方 / 绑定层（S4/S8：由 pending binding PAYLOAD 重派生） | INTENT/RESULT 的 signed envelope 内 | 与 `binding_digest` 联合唯一标识一次业务动作 |
| `authorization binding` | 授权/预算层（D11 Receipt，`e1_receipts.py`） | Receipt + PendingExecution | 签名绑定 scope；`binding_digest` 参与 INTENT |
| Journal INTENT | Service（经 `AuthorityJournal.append(phase="INTENT")`，S4/S5） | 独立 Journal SQLite（signed） | 可信记录器；非执行证明（S9） |
| 外部业务副作用 | TrustedToolExecutor dispatch（在四道 pre-dispatch gate 之后） | 外部系统（本地文件系统/DB/远程） | **本机 Journal 不控制其 exactly-once** |
| Journal RESULT | Service（`before_store_commit` 回调，Receipt 签名后、本地提交前追加，S8） | 独立 Journal SQLite（signed，含 execution_receipt） | 权威记录原 Receipt；非执行证明 |
| Receipt | Coordinator（`e1_receipts.py`，D11 签名） | ExecutionStore 行 + RESULT envelope | 原签名恢复，NEVER re-sign（S9） |
| Recovery State | Executor（`E1CLocalState` cursor，S10） | **与 ExecutionStore 同一 DB 文件**（S8） | 单调 cursor，已应用 seq checkpoint digest 不可变 |

**执行顺序**（源码事实 S8）：`BEGIN IMMEDIATE`（真实 ExecutionStore DB）→ dedup → Journal 查询 → G2 → INTENT → dispatch（外部副作用）→ Receipt 签名 → RESULT 追加（before_store_commit）→ 本地行提交 → 释放锁。

### 7.2 12 崩溃窗口（B2）

| # | 崩溃窗口 | 可能重复 | 可能漏执行 | 可能误判未执行 | 自动恢复 | 外部查询 | 人工介入 |
|---|---|---|---|---|---|---|---|
| 1 | INTENT 写入前 | 否（无 dispatch） | 否（未 dispatch） | 否 | 是（重试走正常 dedup） | 否 | 否 |
| 2 | INTENT 写入过程中 | 否 | 可能（半帧无有效 INTENT，dispatch 未发生） | 可能（半帧被判残缺） | 部分（尾部残缺按 §5.3） | 否 | 视证据 |
| 3 | INTENT 已持久化、执行未开始 | 否（dedup 命中原 INTENT） | 可能（崩溃在 dispatch 前） | 可能 | 是（G2 replay 追平后按原 INTENT 继续，S8） | 否 | 否 |
| 4 | 执行过程中 | **可能**（外部副作用可能已发生但无 RESULT） | 可能 | **可能** | 部分（Saga window，S9） | **需要**（D 模型） | 可能需要 |
| 5 | 副作用已发生、RESULT 未写 | **可能** | 否 | **可能**（无 RESULT） | 否（不自动 redispatch） | **需要** | **需要**（`OUTCOME_UNKNOWN`） |
| 6 | RESULT 写入过程中 | 否（幂等键防重复 append，S7） | 否 | 可能（半帧） | 部分（signed Journal 回退，S7） | 否 | 视证据 |
| 7 | RESULT 已写、Receipt 未生成 | 否 | 否 | 否（RESULT 含 execution_receipt，S8） | 是（recover_result_from_entry，S10） | 否 | 否 |
| 8 | Receipt 已生成、返回调用方前 | 否 | 否 | 否 | 是（本地状态可恢复原 Receipt） | 否 | 否 |
| 9 | 调用方重试同一 operation_id | 否（幂等键 `(operation_id, phase)` 命中原 Entry，S7） | 否 | 否 | 是 | 否 | 否 |
| 10 | 不同 operation_id 重试相同业务动作 | **可能**（幂等键不同） | 否 | **可能** | **否**（不自动合并） | **需要**（外部查询） | **需要** |
| 11 | 外部系统超时但实际已执行 | **可能**（超时无 RESULT） | 否 | **可能** | 否 | **需要** | **需要**（`OUTCOME_UNKNOWN`） |
| 12 | 恢复中外部副作用结果无法查询 | **可能**（无法判定是否已执行） | 可能 | **可能** | 否 | 不可用 | **必须**（`OUTCOME_UNKNOWN`） |

> 窗口 4/5/10/11/12 是 exactly-once 无法建立的核心：`SRC` S9 明确 "No exactly-once / execution-truth claims"。这些窗口的诚实状态是 `OUTCOME_UNKNOWN`，不是"已安全恢复"。

### 7.3 三种执行保证严格区分（B3）

| 保证 | 定义 | 本系统能否提供 | 依据 |
|---|---|---|---|
| **At-most-once** | 每个业务动作最多执行一次（可能漏执行） | **否**（无法普遍提供：窗口 4/5 外部副作用可能已发生又重试） | S9；除非外部系统提供幂等键（方案 A） |
| **At-least-once** | 每个业务动作至少执行一次（可能重复） | **否**（不承诺：窗口 5/12 禁止自动 redispatch） | §7.4 D 模型 |
| **Exactly-once** | 恰好执行一次 | **否——`EXACTLY_ONCE_NOT_ESTABLISHED`** | S9 明确否认；需外部幂等+查询+事务联合，当前无 |

**能力分解**（缺失即降级）：
- 本地 Journal（S2/S4/S5）：提供 signed、无缺口、phase 有序的**记录**；`verify_integrity` 重算链与签名；**不是执行证明**（S9）。
- 外部副作用系统：其幂等/事务/查询能力当前 `DEPLOY-UNKNOWN`，不得假设存在。
- `operation_id` 幂等键（S7）：保证**同一 `(operation_id, phase)` 不重复提交 Journal Entry**；不保证外部副作用只执行一次（不同 operation_id 可触发相同业务动作，窗口 10）。
- 外部查询接口：若有，可把窗口 4/5/11 从 `OUTCOME_UNKNOWN` 收敛为已知结果；当前 `DEPLOY-UNKNOWN`。
- 全部缺失时：只能提供 `OUTCOME_UNKNOWN` + 人工核查 + 受控恢复（§7.4 D）。

### 7.4 四方案比较与主/降级方案（B4）

| 方案 | 模型 | 能覆盖 | 不能覆盖 / 前提 | 裁决 |
|---|---|---|---|---|
| A | 外部副作用支持 `operation_id` 幂等键 | 同一 operation_id 重复 dispatch 不产生第二副作用 | 不同 operation_id 同业务动作（窗口 10）不覆盖；外部幂等语义需核实（`DEPLOY-UNKNOWN`） | 条件主方案（若外部契约证实） |
| B | 外部副作用与本地 Journal 共享事务 | 窗口 4/5 的原子提交 | 跨系统事务需外部支持（`DEPLOY-UNKNOWN`）；本机 S9 明确不声称 cross-store atomicity | 不默认采用 |
| C | 外部系统提供可查询执行状态 | 窗口 4/5/11/12 可查证结果 | 查询接口可信度/延迟/可用性需核实（`DEPLOY-UNKNOWN`） | 条件辅助（与 A 组合） |
| D | 外部既不支持幂等也不可查询 | 仅能保证不自动制造新的不确定性 | 无法证明 exactly-once；窗口 4/5/10/11/12 均为 `OUTCOME_UNKNOWN` | **默认降级方案** |

**选定**：默认按 **D 模型**设计诚实边界；若部署环境证实 A（或 A+C），可在独立审查后升级（当前 `DEPLOY-UNKNOWN`）。**不把 D 包装成安全恢复**。

D 模型硬要求：
- 不确定时**禁止自动 redispatch**；
- 标记 `OUTCOME_UNKNOWN`；
- 保留原始 INTENT（S5/signed Journal）；
- 禁止自动重新签发新 operation_id（否则窗口 10 重复业务动作）；
- 提供人工核查与受控恢复流程（`TODO`），恢复需带外确认外部副作用真实结果。

### 7.5 与现有 R5 Journal 对齐（B5，`305a7d6`，`SRC`）

| 核对项 | 源码事实 | 等级 |
|---|---|---|
| INTENT/RESULT 语义 | phase∈{INTENT,RESULT}；INTENT before RESULT；冻结 payload_digest 编码（S4） | `SRC` |
| operation_id | 外层必须等于 envelope 内 operation_id（append 与 verify 双向绑定，S5/S6）；幂等键 `(operation_id, phase)`（S7） | `SRC` |
| binding_digest | 参与 INTENT payload_digest 与 Receipt binding（`e1_receipts.py`）；执行前由 pending binding PAYLOAD 重派生并交叉校验（S8 C4） | `SRC` |
| Receipt | D11 Coordinator Ed25519 签名；恢复返回原 Receipt、NEVER re-sign（S9）；RESULT envelope 携带 execution_receipt | `SRC` |
| cursor | E1CLocalState 与 ExecutionStore 同 DB；单调；已应用 seq checkpoint digest 不可变；超前/改写 fail closed（S10） | `SRC` |
| recovery | G2 seq-by-seq replay，prev/checkpoint/INTENT-RESULT 校验，无 dispatch 直至追平（S8） | `SRC` |
| redispatch 防护 | 持久幂等索引 + signed Journal 回退（S7）；dedup 在 `BEGIN IMMEDIATE` 临界区内（S8） | `SRC` |
| Journal/Store 一致性检查 | `verify_integrity` 全前缀重算 + helper column 交叉校验（S2/S6）；**cross-store atomicity NOT claimed，Saga window（S9）** | `SRC` |

**不得推导**：R5 测试通过（本轮未运行，也无 `TEST-RUN`）**不**推出外部副作用 exactly-once；源码中**不存在**虚构的外部幂等接口（S9 明确否认 exactly-once 声明）。

### 7.6 P6 分层状态裁决（B6）

| 子性质 | 定义 | 协议设计状态 | 源码实现状态 | 测试证据状态 | 外部依赖 | 最终裁决 |
|---|---|---|---|---|---|---|
| **P6-A** | 本地 Journal 不重复提交同一 `(operation_id, phase)` | `ARCH` 支持（幂等协议） | 部分 `SRC`（S7 持久幂等索引 + signed 回退已实现） | `TEST` 断言存在（本轮无 `TEST-RUN`） | 无 | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（同键同 payload 场景；同键异 payload `IdempotencyConflict`） |
| **P6-B** | 恢复不会自动 redispatch 不确定的历史 INTENT | `ARCH` 支持（G2 replay 无 dispatch 直至追平，S8） | 部分 `SRC`（S8/S10 恢复路径返回原 Receipt，无重签） | `TEST` 断言存在（本轮无 `TEST-RUN`） | 无 | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（限本地 Journal/Receipt 层；外部副作用层见 P6-C） |
| **P6-C** | 外部业务副作用 exactly-once | `EXACTLY_ONCE_NOT_ESTABLISHED` | `SRC` 明确否认（S9）；无外部幂等接口 | 无 | 外部幂等键/事务/查询（`DEPLOY-UNKNOWN`） | **`NOT_ESTABLISHED`**（D 模型 `OUTCOME_UNKNOWN`） |
| **P6-D** | Receipt 与实际业务结果一致 | `ARCH` 部分支持（Receipt 签名绑定 binding_digest，S13；RESULT 携带 execution_receipt） | 部分 `SRC`（验签与恢复，S9/S10/S13） | `TEST` 断言存在（本轮无 `TEST-RUN`） | 外部结果可查询性（`DEPLOY-UNKNOWN`） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（限 Receipt 与 Journal 记录一致；与外部真实执行结果一致依赖外部查询，未证） |

**不再使用单一 P6 状态掩盖上述差异。**

---

## 8. P6 业务副作用恢复矩阵（任务包 §11 第二张矩阵）

每个场景：`PRECONDITION → EVENT → PERSISTED STATE → RECOVERY DECISION → SERVICE DECISION`。

| # | PRECONDITION | EVENT | PERSISTED STATE | RECOVERY DECISION | SERVICE DECISION |
|---|---|---|---|---|---|
| 1 | 无该 operation_id | INTENT 写前进程崩溃 | 无 Journal 痕迹 | 无需恢复 | 新请求可重试（正常 dedup） |
| 2 | 无该 operation_id | INTENT 写中崩溃 | 半帧（残缺） | `TAIL_PARTIAL`；无副作用证据→保留 last valid commit；有证据→`RECOVERY_REQUIRED` | 拒绝直到扫描确定 |
| 3 | INTENT 已持久化 | dispatch 前崩溃 | signed INTENT，无 RESULT | G2 replay 追平，按原 INTENT 继续（无重复 dispatch，S8） | 继续原请求 |
| 4 | INTENT 持久化 | 执行中崩溃 | INTENT，外部副作用未知 | `OUTCOME_UNKNOWN`；不自动 redispatch；尝试外部查询 | 拒绝自动重试；人工核查 |
| 5 | 授权配置已提交 | 副作用已发生、RESULT 未写 | INTENT + 外部副作用，无 RESULT | `OUTCOME_UNKNOWN`；保留 INTENT；禁新 operation_id | 人工核查外部结果；受控恢复 |
| 6 | INTENT 已持久化 | RESULT 写中崩溃 | 半帧 RESULT | signed Journal 回退找原 Entry（S7）；`IdempotencyConflict` 防护 | 幂等返回原结果 |
| 7 | RESULT 已写 | Receipt 未生成崩溃 | RESULT 含 execution_receipt | `recover_result_from_entry` 提取原 Receipt（S10），不重签 | 返回原 Receipt |
| 8 | Receipt 已生成 | 返回调用方前崩溃 | Receipt 在 ExecutionStore | 本地状态恢复原 Receipt | 返回原 Receipt |
| 9 | 同 operation_id 已执行 | 调用方重试 | 幂等索引 + signed Journal 均有原 Entry | 命中原 Entry（S7），不 append | 返回原结果 |
| 10 | 业务动作已执行 | 不同 operation_id 重试相同动作 | 新 operation_id 无幂等命中 | 无法判定相同业务动作 | **禁自动合并**；`OUTCOME_UNKNOWN`；人工核查 |
| 11 | 外部调用超时 | 外部实际已执行但响应丢失 | INTENT，无 RESULT | `OUTCOME_UNKNOWN`；外部查询（`DEPLOY-UNKNOWN`） | 禁自动 redispatch；人工 |
| 12 | 恢复中 | 外部结果不可查询 | INTENT 或残缺，无外部证据 | `OUTCOME_UNKNOWN`；保留全部证据 | **必须人工介入**；受控恢复 |

**覆盖核对**：普通进程崩溃（1/2）、OS 崩溃（2/6，D-P1）、部分写入（2/6）、中间记录损坏（§5.3）、并发写入（§5.1）、多 Service 实例（§5.1）、快照回滚（§6.4 D-P3）、恶意管理员（S3）、Journal 重放（3/9/10）、外部超时（11）、已执行响应丢失（11）、重复 operation_id（9）、不同 operation_id 同动作（10）、Receipt 丢失（7）、外部结果不可查询（12）、人工恢复冲突（10/12）——全部覆盖。

---

## 9. C7-A：activation 标识与确定性扫描（任务包核心 C）

### 9.1 三类标识拆分（C1）

R3.2.1 §4.5 第 235 行用 `activation_id <= last_activation`，但 §8.3 把 `activation_id` 声明为 `integer/string`——`<=` 对 string 是字典序、对 int 是数值序，类型不一致且语义混乱。R3.2.2 明确拆三类：

| 标识 | 类型 | 职责 | 比较方式 | 来源 |
|---|---|---|---|---|
| `activation_id` | opaque string（建议 UUIDv4/ULID），**不参与顺序比较** | 唯一标识一次激活事件（幂等/去重/引用） | 仅相等比较 `==`；禁止 `<`/`<=` | 激活主体生成 |
| `activation_sequence` | uint64 | 激活的严格递增顺序（防重放/单调判定） | 数值 `<`/`<=`/`==` | 激活主体，deployment 内单调 |
| `config_version` | uint64 integer | 配置内容版本（单调不降，允许跳过） | 数值 `<`/`>=` | ADMIN 清单 |

**不变量**：`activation_sequence` 严格单调不复用；`config_version` 单调不降（同版本可多次不同 activation）；`activation_id` 全局唯一但不隐含顺序。所有比较合法（§9.3 伪代码据此修正）。

### 9.2 十类情形重审（C2）

| 情形 | 判定 | 恢复状态 |
|---|---|---|
| 同版本同配置不同 `activation_id` | 合法重新激活；要求 `activation_sequence` 递增、`activation_id` 唯一 | 纳入前缀，取最新为 current |
| 同版本不同配置内容 | 配置分叉（比 `config_content_identity`） | `RECOVERY_REQUIRED("FORK_SAME_VERSION")` |
| 不同版本相同配置 | 合法（元数据推进）；按 version 单调 | 纳入前缀 |
| 相同 `activation_id` 不同记录 | 激活标识复用 | `RECOVERY_REQUIRED("ACTIVATION_ID_REUSE")` |
| 相同 `activation_sequence` 不同记录 | 激活序号冲突（分叉） | `RECOVERY_REQUIRED("ACTIVATION_SEQ_FORK")` |
| 相同 sequence 不同 previous digest | 前序分叉 | `RECOVERY_REQUIRED("PREV_DIGEST_FORK")` |
| 记录缺失 | sequence 缺口 | `RECOVERY_REQUIRED("SEQ_GAP")` |
| 记录损坏 | 中间损坏/未知版本/类型/digest 不符 | `RECOVERY_REQUIRED`（按 §4.3） |
| 记录重复 | 同 `record_digest` 冗余去重；同 sequence 异 digest 分叉 | 去重或 `FORK_AT_SEQUENCE` |
| 快照期间并发写入 | 无法证明扫描输入稳定 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` → `RECOVERY_REQUIRED`（§9.4） |

### 9.3 类型一致的完整伪代码（C2，替换 R3.2.1 §4.5）

```python
def recover_activation(trust_root, frames, side_effect_evidence):
    # 阶段 0：信任根
    if not trust_root_ok(trust_root):                    return RR("TRUST_ROOT")
    # 阶段 1：帧完整性与输入阶段检测（§4.2/§4.3/§5.3）
    parsed, tail_partial = parse_and_classify(frames)    # 中间损坏直接 RR
    by_digest, seen_seq, seen_aid, seen_aseq = {}, {}, {}, {}
    for fr in parsed:
        d = fr.record_digest
        if d in by_digest:                               # 冗余去重
            if by_digest[d].canonical_frame != fr.canonical_frame:
                return RR("DUPLICATE_CONTENT_MISMATCH")
            continue
        by_digest[d] = fr
        s = fr.sequence
        if s in seen_seq and seen_seq[s].record_digest != d:
            return RR("FORK_AT_SEQUENCE")
        seen_seq[s] = fr
        aid = fr.activation_id                           # opaque string，仅相等比较
        if aid in seen_aid and seen_aid[aid].record_digest != d:
            return RR("ACTIVATION_ID_REUSE")
        seen_aid[aid] = fr
        aseq = fr.activation_sequence                    # uint64，数值比较
        if aseq in seen_aseq and seen_aseq[aseq].record_digest != d:
            return RR("ACTIVATION_SEQ_FORK")
        seen_aseq[aseq] = fr
    ordered = sorted(by_digest.values(), key=lambda f: f.sequence)   # 全序

    # 阶段 2：连续前缀验证
    valid, expected_seq, prev = [], 1, GENESIS_DIGEST(trust_root)
    last_aseq = 0
    last_cfgver = trust_root.min_base - 1
    ci_by_version = {}
    for fr in ordered:
        if fr.sequence != expected_seq:                  return RR("SEQ_GAP_OR_REORDER")
        if fr.previous_record_digest != prev:            return RR("PREV_DIGEST_FORK")
        if not signature_valid(fr, trust_root):          return RR("SIGNATURE_INVALID")
        if fr.activation_sequence <= last_aseq:          return RR("ACTIVATION_SEQ_NOT_MONOTONIC")
        if fr.config_version < trust_root.min_base:      return RR("VERSION_BELOW_BASE")
        if fr.config_version < last_cfgver:              return RR("VERSION_REGRESSION")
        ci = config_content_identity(fr.payload)
        if fr.config_version in ci_by_version and ci_by_version[fr.config_version] != ci:
            return RR("FORK_SAME_VERSION")
        valid.append(fr)
        ci_by_version[fr.config_version] = ci
        expected_seq += 1
        prev = fr.record_digest
        last_aseq = fr.activation_sequence
        last_cfgver = fr.config_version
    if tail_partial and side_effect_evidence.is_for_version(last_cfgver):
        return RR("TAIL_PARTIAL_WITH_SIDE_EFFECT")
    current = valid[-1] if valid else None
    if current is None or is_revoked(current, trust_root):
        return RR("NO_VALID_COMMIT" if current is None else "CURRENT_REVOKED")
    return RecoveryResult(READY=True, current=current, valid_prefix=valid, state="ACTIVE")
```

> 与 R3.2.1 的关键差异：全部 `activation_id` 顺序比较改为 `activation_sequence` 数值比较；`activation_id` 只做相等唯一性检查。类型合法（string 与 uint64 各按其语义比较）。

### 9.4 并发快照语义（C3）

R3.2.1 §4.4 的"双阶段目录枚举 + 复核"仅是两次观察，**不足以被描述为原子快照**。R3.2.2 明确可选约束并给出裁决：

| 约束方案 | 机制 | 本轮裁决 |
|---|---|---|
| 写入锁 + 扫描锁互斥 | 扫描期间 writer 锁被排除；扫描读单一稳定文件状态 | 需 Windows 锁语义（`UNKNOWN`/`TODO`） |
| 固定 generation | 扫描开始时读文件 generation，扫描中写入递增 generation，结束复核不一致→`RR` | `ARCH` 可设计；本机 generation 回滚不可检测（S3） |
| append-only log 扫描终点 | 扫描固定 `end_offset`；只读该偏移前的完整帧；之后写入不纳入本次扫描 | `ARCH` 可达（与 §5.1 "扫描期间写入"一致） |
| 事务快照 | 若 journal 在事务型 DB 中，用事务隔离快照 | 主方案为 append-only 文件，不适用 |
| 无上述可验证语义 | 仅凭两次枚举 | **`SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`** |

**采用**：append-only log 固定 `end_offset` 扫描终点 + generation 复核（前两者组合）；但若无法证明扫描期写入被有效排除 → 显式标 `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`，相关恢复结果 `RECOVERY_REQUIRED`。不依赖"未经证明的双扫描假设"。

### 9.5 失败策略（C4）

下列任一情况**不得自动忽略**，统一进入 `RECOVERY_REQUIRED`：不可解析帧、中间损坏、重复序号冲突、前序摘要不匹配、同版本不同配置、`activation_id`/`activation_sequence` 复用或冲突、无法确定扫描快照、不可信目录状态、`TAIL_PARTIAL` 且存在对应版本的业务副作用证据。仅"尾部残缺且无副作用证据"可按 §5.3 保留 last valid commit 并标记 `TAIL_PARTIAL_OBSERVED`。

---

## 10. C10：完整 Schema（任务包核心 D）

### 10.1 补齐 config_version（D1）

R3.2.1 伪代码使用 `config_version` 却未纳入三层 Schema。R3.2.2 明确：`config_version` 属于 **E2 Activation State**。理由：它随每次配置激活由 ADMIN 清单推进（动态、单次激活生命周期），不是稳定信任锚（不属 E1），也不是提交/见证状态本身（不属 E3，尽管 commit record 引用它）。它必须在 Schema 中定义，否则 §9.3 伪代码引用无 schema 依据。

### 10.2 展开 served_authorization（D2）

R3.2.1 把 `served_authorization` 作为嵌套 object 计 1 字段却不展开。R3.2.2 展开如下（内部字段，全部随 payload 进 record_digest 并由激活主体签名）：

| 内部字段 | 类型 | 说明 |
|---|---|---|
| `activation_id` | opaque string | 对应 E2，唯一激活标识 |
| `activation_sequence` | uint64 | 对应 E2，严格单调 |
| `config_version` | uint64 | 对应 §10.1，配置版本 |
| `service_config_digest` | sha256 digest | Service 实际配置摘要 |
| `executor_config_digest` | sha256 digest | Executor 实际配置摘要 |
| `manifest_digest` | sha256 digest | 清单摘要 |
| `joint_decision_digest` | sha256 digest | 共同激活决定摘要 |
| `durability_level` | enum (D-P0..D-P4) | 声称达到的持久等级 |
| `first_side_effect_guard` | bool | 首次副作用准入标志（须 Commit Point 后才置位） |
| `commit_record_digest` | sha256 digest | 本记录 digest（自引用，与 E3 对应） |
| `served_state` | enum (NOT_SERVED/SERVED) | 是否已开始服务该版本（授权语义，非副作用事实） |

> 保留理由：11 字段均为 §6.2 副作用准入与 §5.3 恢复扫描实际需要；未增删无依据字段。`served_state` 与 `first_side_effect_guard` 分离：前者是授权状态，后者是准入开关，避免"授权即已产生副作用"的语义混淆。

### 10.3 完整 Schema 矩阵（D3）

缩写同 R3.2.1 §8.6；`嵌套`标记该字段为 `served_authorization` 内部字段。

| 层 | 字段 | 类型 | 可变 | 写入 | 验证 | 生命 | 摘要范围 | 签名范围 | 恢复扫描 |
|---|---|---|---|---|---|---|---|---|---|
| E1 | `schema` | string | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 否 |
| E1 | `deployment_id` | string | 否 | ADMIN | 双端比对 | 重部署 | 是 | ADMIN 带外 | 是 |
| E1 | `root_key_digest`/`root_cert_digest` | digest | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 是（验签前置） |
| E1 | `min_base` | uint64 | 否（只升） | ADMIN | 双端比对 | 重部署 | 是 | ADMIN 带外 | 是（版本下界） |
| E1 | `witness_identity` | string\|ABSENT | 否 | ADMIN | 双端加载器 | 重部署 | 否 | ADMIN 带外 | 条件（D-P4） |
| E1 | `algorithm_suite` | string | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 否 |
| E2 | `activation_id` | opaque string | 是 | 激活主体 | 双端 | 单次激活 | 是 | 激活主体 | 是（唯一性） |
| E2 | `activation_sequence` | uint64 | 是 | 激活主体 | 双端 | 单次激活 | 是 | 激活主体 | 是（单调） |
| E2 | `config_version` | uint64 | 是 | ADMIN 清单 | 双端 | 单次激活 | 是 | 清单签名 | 是（版本单调） |
| E2 | `epoch` | uint64 | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（重放判定） |
| E2 | `sequence` | uint64 | 是 | 激活主体 | 双端 | 单次提交 | 是 | 激活主体 | 是（§5.3） |
| E2 | `service_config_digest` | digest | 是 | 清单 | Service 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `executor_config_digest` | digest | 是 | 清单 | Executor 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `manifest_digest` | digest | 是 | 清单 | 双端 | 单次激活 | 是 | 清单签名 | 是（内容等价） |
| E2 | `decided_by` | string | 否（重部署变） | 决定文档 | 双端 | 决定 | 是 | `decided_by` | 是（验签） |
| E2 | `key_id` | string | 是（轮换） | ADMIN | 双端按 id 取公钥 | 密钥周期 | 否 | 按 id 验签 | 条件（fail closed） |
| E2 | `not_before` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（门控） |
| E2 | `expiry` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（撤销/租约） |
| E2 | `revocation_epoch` | uint64 | 是 | ADMIN/决定者 | 双端 | 撤销起点 | 是 | ADMIN/决定者 | 是 |
| E3 | `commit_record_digest` | digest | 是 | Commit Record | 双端 | 单次提交 | 是（链摘要） | 激活主体 | 是（前序链） |
| E3 | `served_authorization` | object（见 §10.2） | 是 | 激活主体 | 双端 | 单次提交 | 是（记录内） | 激活主体 | 是 |
| E3 | `external_witness_id` | string\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `witness_counter` | uint64\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `witness_receipt` | bytes\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `commit_state` | enum | 是 | 激活主体 | 双端 | 单次提交 | 是（记录内） | 激活主体 | 是（状态判定） |

### 10.4 字段重统计（D3，无重复计数）

| 类别 | 字段 | 数量 |
|---|---|---|
| E1 Trust Root 顶层 | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State 顶层 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 13 |
| E3 Commit/Witness State 顶层 | commit_record_digest, served_authorization, external_witness_id, witness_counter, witness_receipt, commit_state | 6 |
| **顶层合计** | | **25** |
| `served_authorization` 嵌套叶子 | activation_id, activation_sequence, config_version, service_config_digest, executor_config_digest, manifest_digest, joint_decision_digest, durability_level, first_side_effect_guard, commit_record_digest, served_state | 11 |
| **全部叶子字段总数** | 顶层 25（其中 `served_authorization` 1 个 object 由 11 叶子替代计数）→ 25 − 1 + 11 | **35** |

> 计数纪律：顶层字段 25（E2 由 R3.2.1 的 11 增至 13，含新增 `activation_sequence` 与 `config_version`）；若把 `served_authorization` 展开为叶子，则全部叶子字段 35。R3.2.1 的"23 字段"不再有效。E2 中 `activation_id`/`activation_sequence`/`config_version` 与 `served_authorization` 内的同名字段是**同一语义值的引用**（不重复计数为不同实体），但作为不同对象内的实例分别列出其存储位置。

---

## 11. C8/P3/P3′ 状态降级

### 11.1 P3（C8-A）
P3 原始强实时双端 ACTIVE 语义**继续保持 `NOT_ESTABLISHED`**，不修改定义，不因任何弱化性质改写。

### 11.2 P3′ 降级（C8-B）
R3.2.1 把 P3′ 标为 `ESTABLISHED_UNDER_ASSUMPTIONS`。本轮降级为 **`DESIGN_CANDIDATE`**。理由：租约模型尚未经过实现与部署验证，且以下 10 项要素未被严格定义与验证：

1. 租约签发时间；2. 租约接收时间；3. 有效期起算规则；4. 可信时钟模型；5. 单调时钟重启行为；6. 网络延迟上界；7. 决定者密钥撤销传播；8. 最大陈旧窗口的可证上界；9. 请求执行中租约失效的处理；10. 副作用已发生但 Receipt 未写入的处理（与 P6-C `OUTCOME_UNKNOWN` 联动）。

**裁决**：没有经过实现与部署验证的租约模型，不称为已建立的系统安全保证。P3′ 仅为设计候选，不得冒充 P3，不得作为系统放行的已证依据。原 R3.2.1 §6.2 十场景推演保留为设计参考，但其"状态"列中的 `ESTABLISHED_UNDER_ASSUMPTIONS` 一律以本轮 `DESIGN_CANDIDATE` 覆盖。

---

## 12. C9 保持范围（任务包 §9）

本轮**不**大规模重写 C9，完全保留 R3.2.1 §7 的结论：
- `DaclView` 不保留 ACE 顺序（`SRC`，S11）；
- L1-b/L2/L3 未经实测，`UNKNOWN`；
- 真实 Windows 多账户隔离测试未执行，本轮无 `TEST-RUN`；
- canonical ordering 的源码扩展仍为 `TODO`；
- 不声称 Windows 有效权限已验证。

与新 Schema/持久性相关的交叉引用已在本轮更新：`durability_level` 采用 D-P0–D-P4（§6.4），与 §10.2 嵌套字段一致；C9 的 ACL 结论不受本轮 Schema 变更影响，仍为 `UNKNOWN`/`TODO`。

---

## 13. 性质与故障模型总表（任务包 §10）

### 13.1 持久性故障模型表（D-P0–D-P4，与安全性质分离）

| 编号 | 故障模型 | 保证 | 不保证 | 状态 |
|---|---|---|---|---|
| **D-P0** | 进程崩溃 | 已 flush 完整帧可读；§5.3 前缀重建；尾部残缺可识别 | 内存未落盘状态；半帧（按尾部残缺处理） | **`ESTABLISHED`（`ARCH`，进程崩溃模型内）** |
| **D-P1** | 操作系统崩溃 | flush 成功则内容预期保留（语义未实测） | 目录项持久化、未 flush 写入 | **`UNKNOWN`**（不声称保证） |
| **D-P2** | 突然断电 | 仅 FUA+目录项落盘+电源故障实测通过才成立（本轮无） | 一般本地写入掉电持久 | **`NOT_ESTABLISHED`** |
| **D-P3** | 本地快照/管理员回滚 | 本机无保证（S3 明确不证明抗回滚） | 已提交不可回退、曾服务痕迹 | **`NOT_ESTABLISHED`** |
| **D-P4** | 外部见证失效/冲突 | 见证可信时可检出 D-P3 回滚 | 见证失陷/分区不可用 | **`DEPLOY-UNKNOWN`/`NOT_ESTABLISHED`** |

### 13.2 安全性质表（P1–P6，含 P3′、P6 分层）

| 性质 | 定义 | 依赖 | 证据 | 状态 |
|---|---|---|---|---|
| **P1** | 已提交配置版本不可回退 | 持久性模型；§5.3 扫描；信任根 min_base | `ARCH`/`SRC`/`UNKNOWN` | **D-P0 内 `ESTABLISHED`；D-P1+ `NOT_ESTABLISHED`** |
| **P2** | 实际配置绑定共同决定 | 双端摘要、不可变快照、决定文档双向绑定 | `ARCH` | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（决定者可信、验签正确） |
| **P3** | 原始强实时双端 ACTIVE | 实时协调 | `ARCH` | **`NOT_ESTABLISHED`**（原义保留） |
| **P3′** | 租约内有界陈旧性 | 时钟/租约/密钥 | `ARCH` | **`DESIGN_CANDIDATE`**（本轮降级，§11.2） |
| **P4** | 激活决定不可重放 | sequence/epoch/签名/activation_sequence 单调 | `ARCH`/`SRC` | **协议层 `ESTABLISHED`；整机回滚 `UNKNOWN`** |
| **P5** | 未知密钥或版本 fail closed | Trust Root key 状态机、加载器 | `ARCH`/`SRC` | **协议层 `ESTABLISHED`；实现 `TODO`** |
| **P6-A** | 本地 operation_id 不重复提交 | Journal 幂等索引 + signed 回退 | `SRC`/`TEST`（S7；本轮无 `TEST-RUN`） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（同键同 payload） |
| **P6-B** | 不确定 INTENT 不自动 redispatch | Recovery（G2 replay 无 dispatch） | `SRC`/`TEST`（S8/S10） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（本地层） |
| **P6-C** | 外部副作用 exactly-once | 外部幂等/事务/查询（`DEPLOY-UNKNOWN`） | `DEPLOY-UNKNOWN`/`SRC`（S9 否认） | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| **P6-D** | Receipt 与实际业务结果一致 | 外部结果查询/绑定 | `ARCH`/`SRC`/`DEPLOY-UNKNOWN` | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（限 Journal/Receipt 一致；外部真实结果未证） |

**不得包装项**：P3 全体、P6-C、D-P2/D-P3/D-P4 均为 `NOT_ESTABLISHED`/`UNKNOWN`；P3′ 为 `DESIGN_CANDIDATE` 不是已建立；不得写成测试通过或形式化证明。

---

## 14. 综合故障时序（任务包 §11，5 要素：PRECONDITION → EVENT → PERSISTED → RECOVERY → SERVICE）

### A. C7-B 持久化故障矩阵

| # | PRECONDITION | EVENT | PERSISTED STATE | RECOVERY DECISION | SERVICE DECISION |
|---|---|---|---|---|---|
| C1 | 无新配置 | commit 写入前进程崩溃 | 旧帧完整，新版本仅内存 | 前缀止于旧版 | 按旧版门控判断 |
| C2 | 无新配置 | commit 部分写入进程崩溃 | 尾部残缺帧，无副作用证据 | 保留 last valid + `TAIL_PARTIAL_OBSERVED` | 门控通过后按旧版服务 |
| C3 | 旧版 ACTIVE | commit 写中 OS 崩溃 | 帧可能完好或缺失（D-P1 `UNKNOWN`） | 完好→前缀含新版；缺失→止旧版，本机不可区分 | 完好按新版；否则 fail closed |
| C4 | 旧版 ACTIVE | 完整帧 append+flush 后崩溃 | 完整帧在 | 前缀含新 commit → READY@新版 | 门控通过后服务新版 |
| C5 | 完整帧 | 中间帧损坏 | 中间损坏（非尾部） | `RECOVERY_REQUIRED`（不跳过） | 拒绝 |
| C6 | 完整帧 | 两个 writer 并发 append | sequence 分叉/dup | `FORK_AT_SEQUENCE`/`DUP_SEQUENCE` → `RR` | 拒绝 |
| C7 | 多 Service 实例 | 第二实例尝试写 | 获取 writer 锁失败 | 无新帧；第二实例 fail closed | 拒绝该实例写入 |
| C8 | 新版本 ACTIVE | 整机快照回滚（D-P3） | 帧与痕迹一并回退 | 本机前缀止旧版，不可检测曾服务新版 | 错误按旧版（边界外 `NOT_ESTABLISHED`） |
| C9 | 管理员权限 | 删最高帧/回滚文件 | 前缀止旧版，痕迹消失 | 本机不可检测（`UNKNOWN`） | 边界外；须带外核对 |
| C10 | 采用见证 | 见证计数 > 本地最高 sequence | 本地帧旧、见证新 | 检出回滚 → `RECOVERY_REQUIRED` | 拒绝 |
| C11 | 采用见证 | 见证不可用/失陷（D-P4） | 见证 ack 缺失/冲突 | `RECOVERY_REQUIRED` | fail closed |
| C12 | 尾部残缺 | 残缺对应版本已有副作用证据 | 残缺帧 + 副作用证据 | `TAIL_PARTIAL_WITH_SIDE_EFFECT` → `RR` | 拒绝；人工核对 |

### B. P6 业务副作用恢复矩阵
见 §8 完整 12 场景表（覆盖列表见 §8 末）。

### 综合覆盖核对（任务包 §11 清单）
普通进程崩溃（C1/C2、§8-1/2）、OS 崩溃（C3、§8-2/6）、部分写入（C2/§8-2/6）、中间记录损坏（C5）、并发写入（C6）、多 Service 实例（C7）、快照回滚（C8）、恶意管理员（C9）、Journal 重放（§8-3/9/10）、外部超时（§8-11）、已执行响应丢失（§8-11）、重复 operation_id（§8-9）、不同 operation_id 同动作（§8-10）、Receipt 丢失（§8-7）、外部结果不可查询（§8-12）、人工恢复冲突（§8-10/12）——全部覆盖，且每场景给出完整 5 要素，未用笼统 fail closed 代替推演。

---

## 15. R3.2.1 → R3.2.2 差异表

| 维度 | R3.2.1 | R3.2.2 | 性质 |
|---|---|---|---|
| 核心结构 | 单一 Journal 记录同时解决 commit/served/P6 | 拆开 C7-B（配置提交）与 P6（业务副作用），不混为原子假设 | 核心转向 |
| `one append = atomic record` | 隐含前提 | 明确不先验接受，分 6 层审查（§4.1） | C7-B |
| 记录格式 | 一行 JSON + 换行 | 长度前缀二进制帧（magic/version/type/length/seq/prev/payload/digests/marker/signature，§4.2） | C7-B |
| 并发写入 | 未定义 | 单写者模型 + 锁 + generation + 多实例 fail closed（§5.1） | C7-B |
| 恢复算法 | §4.5（基于目录枚举 + JSON） | §5.3 基于帧边界的完整伪代码（12 步，区分尾部残缺/中间损坏） | C7-B/A |
| 持久性编号 | P0–P4（与性质 P1–P6 混用风险） | D-P0–D-P4（与 P1–P6 严格分离，§6.4/§13.1） | 命名纪律 |
| P6 | 单一状态 `ESTABLISHED_UNDER_ASSUMPTIONS`/实现 NOT；"无幂等机制" | P6-A/B/C/D 四层裁决；据 S7 更正"已实现持久幂等"；P6-C `NOT_ESTABLISHED`（§7.6） | P6 重写 |
| exactly-once | 隐含可期 | `EXACTLY_ONCE_NOT_ESTABLISHED`；D 模型 `OUTCOME_UNKNOWN` + 禁自动 redispatch（§7.3/§7.4） | 诚实性 |
| activation 标识 | `activation_id` int/string 却 `<=` 比较 | 拆 `activation_id`(string)/`activation_sequence`(uint64)/`config_version`(uint64)，类型一致（§9.1/§9.3） | C7-A |
| 并发快照 | 双阶段目录枚举 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` + append-only end_offset/generation（§9.4） | C7-A |
| config_version Schema | 伪代码引用但未入 Schema | 纳入 E2，说明理由（§10.1） | C10 |
| served_authorization | object 计 1 字段未展开 | 展开 11 内部字段（§10.2） | C10 |
| 字段计数 | 23 | 顶层 25 / 全部叶子 35（§10.4） | C10 |
| P3 | `NOT_ESTABLISHED` | `NOT_ESTABLISHED`（不变） | C8-A |
| P3′ | `ESTABLISHED_UNDER_ASSUMPTIONS` | **`DESIGN_CANDIDATE`**（§11.2） | C8-B |
| C9 | L1-a..L3 边界 | 完全保留（§12） | 保持 |
| 最终状态 | `READY_FOR_R3_2_1_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_2_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述 R3.2.2 相对 R3.2.1 的设计差异，不表示 R3.2.1 已通过或已被重置。

---

## 16. 未决问题（Unresolved Questions）

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | Windows 文件 API（WriteFile/FlushFileBuffers/LockFileEx）的帧完整与掉电语义 | `UNKNOWN`/`TODO` | D-P0/D-P1；需官方契约核实与实测 |
| Q2 | 外部单调见证服务是否部署、可信与可用边界 | `DEPLOY-UNKNOWN` | D-P3/D-P4 覆盖 |
| Q3 | TPM 实际能力（NV 计数寿命/隔离/物理模型） | `UNKNOWN` | 不采用；需权威 TCG 规范核实 |
| Q4 | 单写者锁在 Windows 的可验证实现与 stale 恢复 | `UNKNOWN`/`TODO` | §5.1；本机锁不防恶意管理员 |
| Q5 | 并发快照 `end_offset` + generation 的可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | §9.4 |
| Q6 | 外部业务副作用是否支持 operation_id 幂等/事务/查询 | `DEPLOY-UNKNOWN` | P6-C；A/C 方案前提 |
| Q7 | 外部系统超时后真实执行结果的查询接口 | `DEPLOY-UNKNOWN` | §8 窗口 11/12 |
| Q8 | 人工核查与受控恢复流程的具体设计 | `TODO` | D 模型必需 |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 L1-b/L2/L3 |
| Q10 | 强实时 P3 的同步屏障/共识机制 | `NOT_ESTABLISHED`/`TODO` | P3 原始目标 |
| Q11 | P3′ 十项要素的定义与实现部署验证 | `DESIGN_CANDIDATE`/`TODO` | §11.2 恢复 ESTABLISHED 的前提 |
| Q12 | 生产装配（信任根/commit/journal/门控实际调用点） | `DEPLOY-UNKNOWN`（`SRC`: `PRODUCTION_WIRING_ABSENT`） | 全部保证的实现前提 |

---

## 17. 下一轮独立审查清单

建议优先攻击：
1. §4.1 六层区分是否真正拆开"逻辑完整/写完成/进程崩溃/OS 崩溃/断电/快照"？`one append = atomic record` 是否被隐式保留？
2. §4.2 记录格式能否真的判定"完整一条"？长度前缀+marker+双 digest 是否有边界歧义？`MAX_RECORD_LEN` 与残缺分类（§4.3）是否自洽？
3. §5.3 恢复伪代码是否真的不跳过中间损坏、不选最长分支、不把尾部截断当作"无事发生"？`side_effect_evidence` 从何而来、可信吗？
4. §5.1 单写者锁与 §9.4 快照语义是否循环依赖？`SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` 是否如实标注而非被其他段落偷偷假设？
5. §7.6 P6 分层是否与 S7/S8/S9 源码事实一致？"现有源码无幂等机制"的更正（S7）是否准确？P6-C `NOT_ESTABLISHED` 是否被 P6-A/B 的成功掩盖？
6. §7.3/§7.4 是否虚构外部幂等能力？D 模型 `OUTCOME_UNKNOWN` + 禁自动 redispatch + 禁新 operation_id 是否贯穿 §8 全部相关窗口？
7. §9.1 三类标识类型是否真正合法（无 string `<=`）？§9.3 伪代码与 §5.3 是否一致、无重复定义冲突？
8. §10.4 字段计数（顶层 25 / 叶子 35）是否无重复计数？`config_version` 归 E2 与 `served_authorization` 内同名字段是否造成语义重复？
9. §11 P3′ 是否真降为 `DESIGN_CANDIDATE`？十项要素是否如实反映"未验证"？P3 是否始终 `NOT_ESTABLISHED`？
10. §13 两张总表状态是否与 §4–§12 论证一致？D-P 与 P1–P6 是否全程无混淆？
11. 证据纪律：是否把 `TEST` 写成 `TEST-RUN`、把 `ARCH` 写成 `SRC`、把 signed Journal 写成 exactly-once、把设计写成实现？

---

## 18. Evidence Classification and Limitations

### 18.1 证据分类汇总
| 分类 | 覆盖内容 |
|---|---|
| `SRC` | §3 的 13 项源码事实（基线 `305a7d6`，本轮 `git show` 实读）：canonical 原语、Journal 不变量/冻结编码/身份硬化/verify、幂等双层权威、Executor Saga window 与边界声明、cursor 恢复、DaclView 不保序、Service 归属检查、D11 Receipt 验签绑定 |
| `TEST` | R5 既有测试断言（本文件引用但未新增/运行） |
| `TEST-RUN` | **无**；本轮未运行任何测试 |
| `ARCH` | §4–§14 全部协议设计、记录格式、恢复算法、P6 分层、故障推演 |
| `UNKNOWN` | Windows 文件锁/flush/rename 掉电语义、外部系统幂等/查询能力、TPM/见证、C9 L1-b/L2/L3、快照可检测性、跨机时钟 |
| `TODO` | journal 帧格式/单写者锁/恢复实现、人工恢复流程、DaclView 顺序扩展、密钥装配、P3′ 要素验证 |
| `DEPLOY-UNKNOWN` | 见证/TPM/密钥安装、外部副作用系统能力、`min_base` 建立、生产装配（`PRODUCTION_WIRING_ABSENT`） |

### 18.2 权威参考
- C9 Windows 语义沿用 R3.2 §13.2 已核实的 Microsoft 官方文档（MS-DTYP 2.5.3.2、How AccessCheck Works、Order of ACEs in a DACL）；本轮未重新联网核查，未新增声称。
- 未核实条款的机制（TCG TPM NV 单调计数器能力边界、Windows 文件 API 掉电契约）标 `UNKNOWN`，不编造引用。
- P6 的 exactly-once 否定结论以源码 S9 原文为据，不依赖外部未核实资料。

### 18.3 最终边界声明
- 本轮**仅新增本文件**；未修改源码、测试、R3/R3.1/R3.2/R3.2.1 规范、独立审查报告；未切分支、未 reset/clean/rebase、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- R3.2.1 的独立核查结论不变；本文件不是对 R3.2.1 的覆盖或翻案；R3.1 的 `REJECTED` 不变。
- 本文件是**设计协议**，不是实现、不是形式化证明、不是审查通过，**不提供 exactly-once**。
- **最终状态：`READY_FOR_R3_2_2_INDEPENDENT_REVIEW`**。不解除 H1′/H2 `DESIGN_HOLD`，不进入生产装配，不进入 R-B/R-C，不宣称生产级安全。完成后停止，等待独立审查。
