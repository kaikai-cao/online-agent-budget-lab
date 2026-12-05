# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.3

**统一 Executor 配置信任协议规范（R3.2.3 定向协议语义修复版）**

- **目标状态**：`READY_FOR_R3_2_3_INDEPENDENT_REVIEW`
- **性质**：纯协议语义修复；仅新增本文档一份，不修改源码、测试、R3/R3.1/R3.2/R3.2.1/R3.2.2 规范或任何独立审查报告。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.2.md`（Blob `90f2a95347cf7850751ab5adb834a72796cbfbbf`，827 行）。R3.2.2 独立审查确认的协议缺陷由本任务包给出，本轮只处理这些缺陷。
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **仓库基线**：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，BASE `4ed83fdc2c2249280f708f4fc2fad7aea6a5ea08`，parent `10d5fa3096a31e90c87f06a1666ef4b417b2837f`。
- **R-A2 历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有 `SRC` 均经 `git show 305a7d6:<path>` 本轮实际读取，未用当前 HEAD 替代）。
- **证据等级**：`SRC` 源码事实 / `TEST` 测试源码断言 / `TEST-RUN` 实际运行结果（**本轮无**）/ `ARCH` 协议设计与逻辑推论 / `UNKNOWN` 缺证据 / `TODO` 未实现 / `DEPLOY-UNKNOWN` 依赖部署。

> **边界声明（先行）**：本文件是设计协议语义修复，不是实现，不是形式化证明，不是审查通过，不是生产部署就绪。完成本文件仅表示可进入下一轮独立设计审查。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**代表 P6-C 或 P3 已成立；**不**代表存在 exactly-once 能力。

---

## 1. 执行摘要与本轮修改边界

### 1.1 保留项（不推倒重来）

R3.2.2 中经独立审查认为合理的部分，本轮**原样保留或仅作交叉引用更新**：

| 保留项 | 位置 | 说明 |
|---|---|---|
| 持久性分层 `D-P0`–`D-P4` | R3.2.2 §6.4/§13.1 | 与安全性质 `P1`–`P6` 严格分离 |
| P6-A/B/C/D 拆分框架 | R3.2.2 §7.6 | 不以单一 P6 状态掩盖不同保证 |
| P3′ 降级 `DESIGN_CANDIDATE` | R3.2.2 §11.2 | 不冒充 P3，不作为放行依据 |
| 13 项源码事实 | R3.2.2 §3（S1–S13） | 本轮复核并新增 3 项（S14–S16） |
| C9 证据边界 | R3.2.2 §12 | L1-b/L2/L3 `UNKNOWN`，不改 ACL 源码 |
| `activation_id`/`activation_sequence`/`config_version` 三类标识 | R3.2.2 §9.1 | 类型合法，本轮仅处理关联回滚 |

### 1.2 本轮修复的四组协议缺陷

| 组 | 缺陷 | 根因 | 本轮修复 |
|---|---|---|---|
| **A. C7-B 编码** | §10.2 `commit_record_digest` 放入 payload 又要求等于当前 `record_digest`；§4.2 `signature` 位于 payload 内却对覆盖 payload 的 `record_digest` 签名 | 被摘要字段反向依赖该摘要 → 循环定义 | §4 改成单向链 `payload → payload_digest → record_core → record_digest → signature → frame`；当前记录摘要**不进入**自身 payload（§4.1/§4.2）；§12 从 payload 移除该字段 |
| **B. 状态生命周期** | `served_state`/`first_side_effect_guard` 放在不可变 COMMIT 中却承担动态语义 | 可变状态被塞进不可变提交记录 | §7 选方案 C（派生状态）+ 独立追加 `SERVING_ADMITTED` 事件；二者从 COMMIT 移除；明确"授权状态 ≠ 业务执行事实" |
| **C. side_effect_evidence** | §5.3/§9.3 用它决定尾部残缺后能否继续服务，但其来源/认证/绑定未定义；且配置恢复直接使用业务证据 | 用未定义证据推导"副作用未发生"，并把业务状态塞进配置恢复 | §8 定义 6 类证据来源与信任模型；**配置恢复不再接收业务证据**（§6.3），尾部残缺一律 `RECOVERY_REQUIRED`；业务恢复独立建模（§9） |
| **D. P6-B 恢复语义** | §8 场景 3 "G2 replay 追平后按原 INTENT 继续"隐含"未 dispatch"，但源码中该状态与外部已执行不可区分 | 把 replay 追平（R1）当成可继续执行（R3） | §9 证明不可区分状态、分 R1/R2/R3 三阶段、默认 `OUTCOME_UNKNOWN`、禁自动 redispatch/禁新 operation_id（§9.3–§9.5）；§10 重做矩阵；P6-B 拆 B1/B2/B3（§15.2） |

### 1.3 本轮最重要的语义转向

> **不再把"INTENT 已持久化、尚无 RESULT"默认解释成可以继续执行。**

若重启后无法用可信外部证据证明副作用未发生，则保留 `OUTCOME_UNKNOWN`。这牺牲自动恢复便利性，但不用不可观测状态换取虚假的 exactly-once 保证。源码 S14 明确 `executions` 行无 `IN_PROGRESS`/`DISPATCHED` 状态、dispatch 完成后才 INSERT；S15 明确 `_replay_behind` NO dispatch；S16 明确全 `src/` 无外部状态查询/幂等/共享事务接口。

### 1.4 审查问题 → 修订位置映射

| 审查发现 | R3.2.2 位置 | 根本问题 | R3.2.3 位置 | 验收 |
|---|---|---|---|---|
| record_digest 自引用 | §10.2、§4.2 | payload 内含指向当前 digest 的字段；signature 嵌在 payload 内形成循环 | §4.1–§4.2、§12.2–§12.4 | 单向计算顺序、无反向依赖 |
| 帧布局不完整 | §4.2 | 签名边界、长度语义、溢出处理未定义 | §4.3–§4.5 | 偏移量表、唯一长度语义、异常分类 |
| 状态生命周期 | §10.2 | 动态状态放不可变记录 | §7 | 方案比较 + 状态事件 + 派生规则 |
| side_effect_evidence 未定义 | §5.3、§9.3 | 来源未定义；配置恢复混用业务证据 | §6.3、§8、§9 | 6 来源模型 + 判定表 + 分离 |
| P6-B 错误默认 | §8 场景 3、§7.2 场景 3 | 本地状态不可区分却假设可继续 | §9.1–§9.5、§10、§15.2 | 不可区分证明 + 三阶段 + 矩阵一致 |
| C7-A 关联 | §9.3/§9.4 | digest 修复后前序链、事件序列、快照回滚关联 | §11 | 前序链重定义、序列命名空间、快照复核 |
| C10 关联 | §10.3/§10.4 | 自引用字段、动态字段、新事件字段、计数 | §12 | 重生成矩阵、无重复计数 |

---

## 2. 固定源码基线与证据分类

### 2.1 证据分类（全文强制）

| 等级 | 含义 | 约束 |
|---|---|---|
| `SRC` | 固定基线 `305a7d6` 源码事实 | 仅用于 §3 表；设计对象（帧/commit/事件/证据模型）不得标 `SRC` |
| `ARCH` | 协议设计与逻辑推导 | 不是实现，不是形式化证明 |
| `TEST` | 测试源码断言存在 | 本轮未新增/运行；引用须注明来源 |
| `TEST-RUN` | 实际运行结果 | **本轮无** |
| `UNKNOWN` | 当前无法确认 | Windows/掉电语义、外部系统能力、快照可检测性 |
| `TODO` | 未来实现或验证 | 帧编码/状态事件/恢复/人工流程实现 |
| `DEPLOY-UNKNOWN` | 生产或外部系统未验证 | 见证/TPM/密钥安装、外部副作用幂等与查询能力 |

**硬规则**：不把设计写成实现；不把 `TEST` 写成 `TEST-RUN`；不把 `append`/`flush`/`rename`/DB commit 成功写成掉电持久；不把 signed Journal 存在写成业务执行真实；不把 P6-B1 成立写成 B2/B3 成立；不把设计候选写成已证明性质。

### 2.2 系统模型

- **三方**：配置管理员（ADMIN/决定者）、Service、Executor；外部业务副作用系统（能力 `DEPLOY-UNKNOWN`）。
- **双存储 + 外部系统**：配置 Commit Journal（本轮 §4–§7 对象，append-only）与业务 Journal/ExecutionStore（R5 已有，S2–S10）；二者**不做跨存储原子假设**（S9 原文）。
- **信任边界**：本机软件不抵抗 OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（S3）。

### 2.3 固定源码事实（基线 `305a7d6`，本轮 `git show` 实读）

沿用 R3.2.2 §3 的 S1–S13（本轮已逐项复核，均成立），本轮新增 3 项：

| # | 符号 / 位置 | 事实 | 等级 |
|---|---|---|---|
| S14 | `execution_store.py:28-36,79-137` | `executions` 表 `state TEXT NOT NULL CHECK(state IN ('SUCCEEDED','FAILED'))`；**无** `IN_PROGRESS`/`DISPATCHED` 行状态；`_execute_once_body` 先 `SELECT` 已有行，无行则 `result = execute()`（外部 dispatch）**在任何 INSERT 之前**；仅 dispatch 完成后才 INSERT 完成行；module docstring 明确该事务模式"safe only for deterministic local functions with no external side effects. Do not use this transaction pattern for network/API tools" | `SRC` |
| S15 | `journal_backed_executor.py:903-960` `_replay_behind` | docstring 原文 "NO dispatch occurs here"；验证 seq 连续、prev_digest、checkpoint 绑定、INTENT-before-RESULT、RESULT envelope/签名，恢复原 result+receipt 到 local sync state；只读预检覆盖整个 window（未知 phase / 异属 identity 整次 fail closed） | `SRC` |
| S16 | 全 `src/` grep `external.*(status\|query)`、`idempotency.key`、`shared.transaction`、`FlushFileBuffers` | 仅命中 S7 的 `(operation_id, phase)` 注释；**不存在**外部执行状态查询接口、外部幂等服务接口、共享事务接口或 Windows 刷盘契约实现 | `SRC` |

**由 S14–S16 直接得出的边界**：本机不存在"外部副作用是否已发生"的可信查询路径；本地持久化状态无法区分"未 dispatch"与"已 dispatch 无 RESULT"；任何依赖该区分的自动恢复协议都缺乏证据支撑。

---

## 3. C7-B：完整记录编码（修复 record_digest 自引用）

### 3.1 循环的定义与禁止

R3.2.2 §10.2 把 `commit_record_digest` 放入 `served_authorization`（payload 内），并声明它等于"本记录 digest"；R3.2.2 §4.2 又把 `signature_b64` 放在 payload 内，同时 `record_digest = SHA256(... || payload || ...)`、`signature = Ed25519(record_digest)`。两者都形成：

```
payload 含 X → payload_digest = f(payload) → record_digest = g(payload_digest) → X = record_digest
```

即被摘要字段 X 反向依赖该摘要。**本轮禁止任何形式的反向依赖**，并禁止用"实现时自行处理"回避。

### 3.2 单向计算顺序（唯一，无循环）

定义四个互不相同、严格单向的对象：

| 对象 | 定义 | 输入 | 不得包含 |
|---|---|---|---|
| `record_core` | 待摘要的规范字节串 | header 字节 ‖ payload 字节 ‖ `payload_digest` ‖ `commit_marker` | `record_digest`、`signature` |
| `payload_digest` | payload 的完整性与身份 | `DOMAIN_PAYLOAD` ‖ canonical payload 字节 | `record_digest`、`signature` |
| `record_digest` | 整条记录身份与前序链锚 | `DOMAIN_RECORD` ‖ `record_core` | `signature`、自身 |
| `signature` | 来源认证 | `DOMAIN_SIGNATURE` ‖ `record_digest` | 自身、payload 直接输入 |

**唯一计算顺序**（`ARCH`，不可调换）：

```
canonical payload bytes
  → payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)
  → record_core    = header_bytes || payload_bytes || payload_digest || commit_marker
  → record_digest  = SHA256(DOMAIN_RECORD || record_core)
  → signature     = Ed25519(signer_key, DOMAIN_SIGNATURE || record_digest)
  → physical_frame = record_core || record_digest || signature
```

**引用当前记录摘要的唯一合法方式**：当前 `record_digest` 只作为 **物理帧字段**存在，可由**后续记录**通过 `previous_record_digest` 引用；任何记录**不得**在自身 payload 内引用自身 `record_digest`（§12.2 据此删除 E3 的 payload 内自引用字段）。签名不与 payload 互相嵌套：signature 是帧尾独立定长字段，不在 payload 内。

### 3.3 完整二进制帧布局（可实现）

帧采用**长度前缀 + 定长字段 + 显式签名边界**。`record_length` 语义唯一：**总帧字节数（含 header、payload、payload_digest、marker、record_digest、signature）**；不再出现第二种长度解释。

| 偏移（字节） | 字段 | 类型/编码 | 长度 | 说明 |
|---|---|---|---|---|
| 0 | `magic` | ASCII `IAM2` | 4 | 记录起点；与 R3.2.2 `IAM1` 区分，旧帧按未知版本处理 |
| 4 | `version` | uint16 BE | 2 | 当前 `0x0002` |
| 6 | `record_type` | uint8 enum | 1 | 1=COMMIT, 2=WITNESS_ACK, 3=SERVING_ADMITTED（§7.3） |
| 7 | `header_length` | uint16 BE | 2 | 固定 `57`（header 至 `payload_length` 结束） |
| 9 | `record_length` | uint32 BE | 4 | 总帧长度；≤ `MAX_RECORD_LEN`（建议 1 MiB，配置常量） |
| 13 | `sequence` | uint64 BE | 8 | 全局帧序号，严格递增无缺口 |
| 21 | `previous_record_digest` | raw SHA-256 | 32 | 前一条完整帧的 `record_digest`；创世为 `GENESIS_DIGEST(trust_root)` |
| 53 | `payload_length` | uint32 BE | 4 | payload 字节数；必须 `record_length == 193 + payload_length` |
| 57 | `payload` | canonical JSON UTF-8 | `payload_length` | 唯一编码：`canonical_json_bytes`（S1） |
| 57+n | `payload_digest` | raw SHA-256 | 32 | `SHA256(DOMAIN_PAYLOAD || payload)`，域分离 |
| 89+n | `commit_marker` | ASCII `CMT\0END!` | 8 | 结构终止标记（**非**原子持久性证明，见 §3.6） |
| 97+n | `record_digest` | raw SHA-256 | 32 | `SHA256(DOMAIN_RECORD || record_core)` |
| 129+n | `signature` | raw Ed25519 | 64 | 定长，`Ed25519(DOMAIN_SIGNATURE || record_digest)` |

其中 `n = payload_length`，总长 `= 193 + n`。签名边界由"定长 64 字节 + 位于帧尾 + 总长约束"三重确定，不依赖 JSON 解析。

**长度与溢出规则**：
- `record_length` 必须等于 `193 + payload_length`；不等 → `FRAME_LENGTH_INCONSISTENT`（`RECOVERY_REQUIRED`）。
- `record_length > MAX_RECORD_LEN` → `FRAME_TOO_LARGE`，拒绝读取该帧并停止扫描（防内存耗尽）。
- `payload_length` 为 uint32，加法用 64 位检查溢出；溢出 → `LENGTH_OVERFLOW`。
- `header_length != 57` → `UNKNOWN_HEADER_FORMAT`（`RECOVERY_REQUIRED`）。

### 3.4 记录类型与状态转换

| 类型 | 值 | 写入主体 | 签名主体 | 摘要覆盖 | 前序关系 | 推进 sequence | Commit Point | 恢复解释 |
|---|---|---|---|---|---|---|---|---|
| `COMMIT` | 1 | 配置激活主体（单写者，§5） | 激活主体 `actor_key` | `record_core`（含 payload） | 链到前一条完整帧 | 是 | **是**（满足 §5 全部条件时） | 授权一个 `activation_id`/`config_version` 的配置实例 |
| `WITNESS_ACK` | 2 | 外部见证服务 | 见证服务密钥 | `record_core` | 链到前一条完整帧 | 是 | 否（D-P4 辅助证据） | 外部单调见证确认；缺失不使 COMMIT 失效，但 D-P3 检测能力下降 |
| `SERVING_ADMITTED` | 3 | 激活主体 | 激活主体 `actor_key` | `record_core` | 链到前一条完整帧 | 是 | 否（服务准入事件） | 声明某 activation 已通过配置授权门控（§7.3），**不是业务副作用事实** |

**禁止混淆**：`记录完整`（§3.5 全部校验通过）≠ `记录已签名`（signature 验过）≠ `记录已提交`（COMMIT 且过 §5 Commit Point）≠ `记录已持久化`（D-P1/D-P2 未证）。四者分别判定、分别记录。

### 3.5 完整帧判定与异常分类

完整帧必须**同时**满足：magic 匹配；version 已知；header_length=57；record_type 已知；长度一致且未超上限；读到恰好 `record_length` 字节；`commit_marker` 精确匹配；`payload_digest` 重算一致；`record_digest` 重算一致；signature 验过；`previous_record_digest` 与前序一致（在扫描阶段验证）。**不得**仅凭换行符或 JSON 解析成功判定完整。

| 异常 | 判定 | 恢复 |
|---|---|---|
| 截断帧 | 可读字节 < `record_length` | 位于文件尾 → `TAIL_PARTIAL`；其后仍有 magic → `MID_TRUNCATION` → `RECOVERY_REQUIRED` |
| 长度不一致 | `record_length != 193 + payload_length` | `FRAME_LENGTH_INCONSISTENT` → `RECOVERY_REQUIRED` |
| 长度溢出/超长 | uint32 加法溢出或 > `MAX_RECORD_LEN` | `LENGTH_OVERFLOW`/`FRAME_TOO_LARGE` → 停止扫描 → `RECOVERY_REQUIRED` |
| digest 不符 | payload/record digest 重算不匹配 | `DIGEST_MISMATCH` → `RECOVERY_REQUIRED` |
| 签名无效 | Ed25519 验证失败或 key_id 未知 | `SIGNATURE_INVALID`/`UNKNOWN_KEY` → `RECOVERY_REQUIRED` |
| 未知版本/类型 | version/type 不在支持集 | `UNKNOWN_VERSION`/`UNKNOWN_TYPE` → `RECOVERY_REQUIRED`（不跳过） |
| 重复 sequence | 两帧 sequence 相同 | 同 record_digest → 冗余去重；异 → `FORK_AT_SEQUENCE` → `RECOVERY_REQUIRED` |
| 前序分叉 | 同位置不同 `previous_record_digest` | `PREV_DIGEST_FORK` → `RECOVERY_REQUIRED` |
| 拼接/重复/篡改 | marker 错位、帧边界漂移、digest/签名失配 | 由上述校验捕获，一律 `RECOVERY_REQUIRED` |

### 3.6 Commit Point 与 marker 语义

**Commit Point** = 一条 `COMMIT` 帧同时满足：①帧结构完整（§3.5）；②`payload_digest`/`record_digest` 自洽；③signature 验过；④`previous_record_digest` 链连续；⑤写入读回校验通过（§5.2 步骤 8）；⑥达到声明的持久等级（按 D-P 模型，当前只承诺 D-P0）；⑦完整前缀扫描通过（§6.2）。在此之前**不得**激活配置、不得放行首次业务副作用。

`commit_marker` **只是结构完整性终止标记**，是 `record_core` 的摘要输入之一；它**不证明** OS 或硬件已持久化全部字节。任何把 marker 存在解释为原子/持久保证的表述均被禁止（对应 D-P1/D-P2 `UNKNOWN`/`NOT_ESTABLISHED`）。

---

## 4. 写入、并发与恢复协议

### 4.1 单写者模型（保留 R3.2.2 §5.1 并加强）

| 要素 | 定义 | 状态 |
|---|---|---|
| 写入权持有者 | 唯一配置激活主体（deployment 内一个逻辑 writer，由 ADMIN 决定者指定） | `ARCH`；生产装配 `DEPLOY-UNKNOWN` |
| 写入锁范围 | 从"选 tail（最大 signed sequence）"到"完整帧 append + flush + 读回校验"的临界区 | `ARCH` |
| 锁获得/释放 | 显式 writer 锁文件（独占创建）+ 锁内记录 `generation`；正常释放；异常由 stale 检测接管 | `UNKNOWN`（Windows 句柄/共享模式未实测，S16 无实现）；本机锁不防恶意管理员（S3） |
| 进程崩溃后锁恢复 | 锁文件含 owner PID + `generation`；重启检测 stale owner → 需 ADMIN/见证确认后接管，不自动丢弃 | `ARCH`/`TODO` |
| 多 Service 实例 | 只允许一个 writer；其余为 reader；第二个 writer 争用失败即 fail closed | `ARCH`；实例发现 `TODO` |
| 扫描期间写入 | 扫描固定 `end_offset`（§11.3）；扫描期间写入被锁阻塞或归入"扫描后 generation" | `ARCH`；`SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` |

**禁止**：假设文件锁可防御恶意管理员或整机回滚（S3）；假设多实例各自 append 不冲突；假设 `LockFileEx`/`FlushFileBuffers` 已提供所需语义（S16 明确无实现）。

### 4.2 写入协议（`ARCH`）

```
WRITE(record_type, payload):
  1. acquire_writer_lock(generation)            # 失败 -> fail closed
  2. tail = scan_last_valid_frame(end_offset)   # §6.2，取最大 signed sequence
  3. seq = tail.sequence + 1
  4. prev = tail.record_digest                   # 引用前序帧摘要，非自身
  5. frame = build_frame_v2(seq, prev, type, payload)   # §3.2 单向顺序
  6. append(frame)                              # 单次写，不假设原子
  7. flush(frame)                               # 不假设掉电持久（D-P1/D-P2）
  8. verify_frame_readback(frame)               # 重算 §3.5 全部校验，失败 -> RECOVERY_REQUIRED
  9. release_writer_lock()
```

重复提交幂等：同 `activation_id` + 同 `record_digest` → 幂等成功不重复 append；同 `activation_id` 异 `record_digest` → `ACTIVATION_REUSE` → `RECOVERY_REQUIRED`（§11.2）。

### 4.3 配置恢复算法（**不含业务证据**）

本轮关键修订：**配置恢复签名中删除 `side_effect_evidence` 参数**。配置 Journal 的提交有效性只由配置帧链、签名、信任根判定；业务副作用是否发生属于 P6（§9），二者仅在 §9.4 通过 `activation_id`/`config_version` 明确绑定，不在配置恢复算法内互相调用。

```python
def recover_config(trust_root, journal_bytes, *, end_offset, generation_check):
    # 0. 信任根
    if not trust_root_ok(trust_root):                    return RR("TRUST_ROOT")
    # 1. 快照一致性（§11.3）
    if not generation_check(end_offset):                 return RR("SNAPSHOT_CONSISTENCY")
    # 2. 严格切帧（§3.3/§3.5），只看 end_offset 之前
    frames = parse_frames_v2(journal_bytes[:end_offset])
    parsed, tail_partial = [], False
    for fr in frames:
        cls = classify_frame(fr)                         # §3.5
        if cls == "TAIL_PARTIAL":
            tail_partial = True; break
        if cls != "COMPLETE":
            return RR(cls)                               # 中间损坏/异常不跳过
        parsed.append(fr)
    if tail_partial and any_nonpadding_after(frames[-1]):
        return RR("BYTES_AFTER_TAIL_PARTIAL")
    # 3. 输入阶段：sequence / activation / record_digest 去重与分叉
    by_digest, seen_seq, seen_aid, seen_aseq = {}, {}, {}, {}
    for fr in parsed:
        d = fr.record_digest
        if d in by_digest:
            if by_digest[d].canonical_frame != fr.canonical_frame:
                return RR("DUPLICATE_CONTENT_MISMATCH")
            continue
        by_digest[d] = fr
        s = fr.sequence
        if s in seen_seq and seen_seq[s].record_digest != d: return RR("FORK_AT_SEQUENCE")
        seen_seq[s] = fr
        aid = fr.activation_id                            # opaque string，仅相等比较
        if aid in seen_aid and seen_aid[aid].record_digest != d: return RR("ACTIVATION_ID_REUSE")
        seen_aid[aid] = fr
        aseq = fr.activation_sequence                     # uint64 数值比较
        if aseq in seen_aseq and seen_aseq[aseq].record_digest != d: return RR("ACTIVATION_SEQ_FORK")
        seen_aseq[aseq] = fr
    ordered = sorted(by_digest.values(), key=lambda f: f.sequence)   # 全序
    # 4. 连续前缀验证
    valid, expected_seq, prev = [], 1, GENESIS_DIGEST(trust_root)
    last_aseq, last_cfgver, ci_by_version = 0, trust_root.min_base - 1, {}
    for fr in ordered:
        if fr.sequence != expected_seq:                  return RR("SEQ_GAP_OR_REORDER")
        if fr.previous_record_digest != prev:            return RR("PREV_DIGEST_MISMATCH")
        if not signature_valid(fr, trust_root):          return RR("SIGNATURE_INVALID")
        if fr.activation_sequence <= last_aseq:          return RR("ACTIVATION_SEQ_NOT_MONOTONIC")
        if fr.config_version < trust_root.min_base:      return RR("VERSION_BELOW_BASE")
        if fr.config_version < last_cfgver:              return RR("VERSION_REGRESSION")
        if fr.record_type not in (1, 2, 3):              return RR("UNKNOWN_TYPE")   # 防御
        # 同版本配置内容等价性仅对 COMMIT（type 1）判定；
        # WITNESS_ACK/SERVING_ADMITTED 不携带配置内容摘要，不参与此判据
        if fr.record_type == 1:
            ci = config_content_identity(fr.payload)     # (service, executor, manifest)
            if fr.config_version in ci_by_version and ci_by_version[fr.config_version] != ci:
                return RR("FORK_SAME_VERSION")
            ci_by_version[fr.config_version] = ci
        valid.append(fr)
        expected_seq += 1; prev = fr.record_digest
        last_aseq = fr.activation_sequence; last_cfgver = fr.config_version
    # 5. 尾部残缺：本轮不再用业务证据决定 —— 一律保守
    if tail_partial:
        return RR("TAIL_PARTIAL_PRESENT")                # 见 §4.4 理由
    # 6. 当前 COMMIT / 撤销 / 状态事件派生
    commits = [f for f in valid if f.record_type == 1]
    current = commits[-1] if commits else None
    if current is None or is_revoked(current, trust_root):
        return RR("NO_VALID_COMMIT" if current is None else "CURRENT_REVOKED")
    serving = derive_serving_state(valid, current.activation_id)   # §7.4
    return RecoveryResult(READY=True, current=current, valid_prefix=valid,
                          serving_state=serving, state="ACTIVE")
```

### 4.4 为什么尾部残缺一律 `RECOVERY_REQUIRED`（删除业务证据依赖）

R3.2.2 §5.3 用 `side_effect_evidence.is_for_version(current.config_version)` 决定是否保留 current。本轮删除，理由：

1. 该 `side_effect_evidence` 在 R3.2.2 中无来源、认证、绑定定义（§8.1）；用它放行配置提交等于用未定义证据做安全决策。
2. 配置提交的完整性属于 C7-B，业务副作用是否发生属于 P6；§9.1 证明本地持久化状态不可区分二者，配置恢复**无法**从本机可信地取得该事实。
3. 尾部残缺帧可能正是一条已完成首次副作用准入的 COMMIT（若副作用已发生而 COMMIT 帧尾残缺），此时保留旧 version 会造成 §1.3 禁止的"服务 v2→掉电→回退 v1"。保守进入 `RECOVERY_REQUIRED` 是唯一不依赖不可观测状态的裁决。

代价：D-P0 下尾部残缺（写中进程崩溃）不再自动保留旧版继续服务，需受控恢复。这是有意的可用性牺牲，换取不拿不可观测状态换虚假保证。

### 4.5 不同故障模型的独立恢复结果

| 故障模型 | 配置恢复结果 | 说明 |
|---|---|---|
| D-P0 进程崩溃（写中） | 尾部残缺 → `RECOVERY_REQUIRED`（本轮收紧） | 不再自动保留 last valid；见 §4.4 |
| D-P0 进程崩溃（写后） | 完整帧在，前缀含新 COMMIT → `READY@新版本` | §4.1 层 3 内 |
| D-P1 OS 崩溃 | 依赖 flush/目录项（`UNKNOWN`）；帧完好则纳入，缺失则前缀止旧版且本机不可区分 | 不声称保证 |
| D-P2 断电 | 同 D-P1 更弱；`NOT_ESTABLISHED` | 需 FUA + 实测（S16 无） |
| D-P3 快照/管理员回滚 | 本机无痕迹，前缀止旧版；`NOT_ESTABLISHED` | S3；须见证（D-P4） |
| D-P4 见证失效/冲突 | 见证 ack 缺失/计数冲突 → `RECOVERY_REQUIRED`（如采用） | `DEPLOY-UNKNOWN` |

---

## 5. Commit Point 与 D-P0–D-P4

### 5.1 Commit Point 逐项先后（`ARCH`）

| 序 | 条件 | 判定主体 | 未满足时 |
|---|---|---|---|
| 1 | 帧结构完整（§3.5） | 写入读回 + 恢复解析 | 不得激活 |
| 2 | `payload_digest`/`record_digest` 自洽 | 恢复解析 | 不得激活 |
| 3 | signature 验过、key_id 已知 | 恢复解析 | fail closed |
| 4 | `previous_record_digest` 链连续 | 恢复解析 | 不得激活 |
| 5 | 达到声明持久等级（当前仅 D-P0） | 部署声明 | 不得激活 |
| 6 | 完整前缀扫描通过（§4.3） | 恢复解析 | 不得激活 |
| 7 | 配置激活准入（§5.2） | 门控 | 不得激活 |
| 8 | 首次业务副作用准入（§5.3、§9） | 门控 + 业务恢复 | 不得放行副作用 |

### 5.2 配置激活准入

- COMMIT 记录写入前：不得激活（无授权记录）。
- 写入后但未达持久承诺：不得激活（§5.1 序 5）。
- 扫描验证完成前：不得激活（本地快验/读回 ≠ 全前缀扫描）。
- 记录状态不确定（任一 `RR(...)` 或 `UNKNOWN`）：必须停止服务，进入 `RECOVERY_REQUIRED`。

### 5.3 首次业务副作用准入（联合边界）

C7-B 的 Commit Point 是副作用准入的**必要但不充分**前置。首次业务副作用还需：①双端 `JOINT_DECISION_EFFECTIVE`（R3.2.2 §11，本轮保持）；②配置实例不可变快照校验；③`serving_state == SERVING_ADMITTED` 由 §7.4 正确派生；④业务执行侧 INTENT/dispatch 满足 §9 三阶段。**配置 Commit Point 不推出**副作用 exactly-once（P6-C `NOT_ESTABLISHED`）。

### 5.4 D-P0–D-P4 持久性故障模型（保留 R3.2.2 §6.4，本轮措辞加强）

> 命名纪律：`D-P0`–`D-P4` 是持久性故障等级；`P1`–`P6`（含 P3′、P6-A/B/C/D）是安全性质，二者不得混淆。

| 级别 | 故障模型 | 假设 | 保证（`ARCH`/`SRC`） | 不保证 | 恢复方式 | 是否继续服务 | 证据 |
|---|---|---|---|---|---|---|---|
| **D-P0** | 进程崩溃 | OS 正常、页缓存保留 | 已 flush 完整帧可读；§4.3 前缀重建；尾部残缺可识别 | 内存未落盘态；半帧（按 §4.4 保守 `RR`） | 写后：`READY@新版`；写中：`RECOVERY_REQUIRED` | 条件允许 | `ARCH` |
| **D-P1** | OS 崩溃/正常重启 | 固件缓存保留；目录项语义依赖 OS | flush 成功则内容预期保留（`UNKNOWN`，未实测，S16） | 目录项持久化、未 flush 写入 | 扫描一致则服务；不一致 `RR` | 条件允许（不声称保证） | `UNKNOWN` |
| **D-P2** | 突然断电 | 固件/控制器写缓存可能丢失 | 仅 FUA+目录项落盘+电源故障实测通过才成立（本轮无，S16） | 一般本地写入掉电持久 | 不承诺 | **不作为承诺** | `UNKNOWN` |
| **D-P3** | 快照/管理员回滚 | 攻击者可恢复整机快照 | 本机无保证（S3） | 已提交不可回退、曾服务痕迹 | 须见证或带外核对 | **不作为承诺** | `SRC`+`UNKNOWN` |
| **D-P4** | 见证失效/冲突 | 采用见证路径 | 见证可信时可检出 D-P3 | 见证失陷/分区不可用 | 切备用/停机；`RR` | 不可用时 fail closed | `DEPLOY-UNKNOWN` |

**API 成功 ≠ 持久性**：`WriteFile`/`FlushFileBuffers`/`CloseHandle`/`rename`/SQLite `COMMIT` 成功均不等于掉电持久（S3/S16）。

---

## 6. 配置授权状态生命周期（修复动态状态塞入不可变 COMMIT）

### 6.1 三方案比较与主方案

R3.2.2 §10.2 把 `served_state`（NOT_SERVED/SERVED）与 `first_side_effect_guard`（bool 准入开关）放进不可变 COMMIT payload，但规范要求提交后二者变化。比较：

| 方案 | 机制 | 优点 | 问题 | 裁决 |
|---|---|---|---|---|
| A | 保留在 COMMIT，声明为"提交时不可变初始状态" | 简单 | 与"提交后可能变化"语义冲突；初始值无法表达后续服务事实，易被误读为实时状态 | 不采用 |
| B | 从 COMMIT 移除，改独立追加状态事件 | 状态变化可审计、不可变追加 | 需定义事件序列/绑定/冲突处理（§6.2 给出） | 备选 |
| **C** | 定义为由多条不可变事件派生的状态，不在记录中直接维护可变字段 | 无可变字段；状态由事件序列唯一派生；与 append-only 帧链一致 | 需明确派生函数（§6.4） | **主方案** |

**选定 C 为主方案**（B 是其实现载体：追加 `SERVING_ADMITTED` 事件作为派生输入）。理由：配置提交记录应保持不可变；动态服务状态应由不可变事件派生，而非在 COMMIT 内维护一个会变化的字段。

### 6.2 SERVING_ADMITTED 状态事件（若采用追加事件的实现载体）

| 要素 | 定义 |
|---|---|
| 事件类型 | `record_type = 3`（`SERVING_ADMITTED`） |
| 事件 sequence | 与 COMMIT/WITNESS_ACK **共用**全局帧 `sequence`（同一 append-only 日志，§11.2） |
| 前序摘要 | `previous_record_digest` 链到前一条完整帧（§3.2） |
| 绑定 | payload 含 `activation_id`、`activation_sequence`、`config_version`、双端配置摘要、`joint_decision_digest`；必须与对应 COMMIT 完全一致 |
| 签名主体 | 激活主体 `actor_key`（与 COMMIT 同域） |
| 合法转换 | 对同一 `(activation_id, config_version)`：`NOT_ADMITTED → SERVING_ADMITTED` 一次；不得回退、不得重复 |
| 重复事件 | 同内容（同 record_digest）→ 冗余去重；同 `(activation_id, config_version)` 异内容 → `SERVING_EVENT_CONFLICT` → `RECOVERY_REQUIRED` |
| 冲突事件 | 同一 activation 出现两个不同 `SERVING_ADMITTED` → `RECOVERY_REQUIRED`，不自动选其一 |
| 恢复派生 | §6.4 `derive_serving_state` |

**禁止**：先服务后补写服务状态；先产生副作用后补写准入事件并称原子提交；覆盖原记录更新状态；用最大 sequence 直接推断状态；矛盾事件自动择一。

### 6.3 授权状态与执行状态分离（硬边界）

| 配置授权状态（C7-B/§6–§7） | 业务执行状态（P6/§9） |
|---|---|
| 配置是否提交（COMMIT 帧在前缀中且过 §5） | 是否存在 INTENT |
| 配置是否激活（activation 有效） | 是否已 dispatch |
| Service 是否允许接受该版本请求 | 是否有可信外部执行确认 |
| Executor 是否允许该版本执行 | 是否存在 RESULT |
| `serving_state` 派生值 | 是否能恢复 Receipt / 是否 `OUTCOME_UNKNOWN` |

**硬规则**：禁止用 `served_state`/`first_side_effect_guard`（或从它们派生的 `serving_state`）推导外部副作用已发生或未发生。前者是配置授权事实，后者需要外部证据（§8），二者不可用本地字段互推。

### 6.4 派生函数（`ARCH`）

```python
def derive_serving_state(valid_frames, activation_id):
    admits = [f for f in valid_frames
              if f.record_type == 3 and f.activation_id == activation_id]
    if not admits:                 return "NOT_ADMITTED"
    # 冲突已在 §4.3 输入阶段拦截；此处仅取唯一
    if len({f.record_digest for f in admits}) != 1:
        return RR("SERVING_EVENT_CONFLICT")
    return "SERVING_ADMITTED"
```

`first_side_effect_guard` 不再作为存储字段：它被替换为"准入条件组合"——`serving_state == SERVING_ADMITTED ∧ Commit Point 全过 ∧ 双端门控通过`（§5.3），是运行时判据，不是记录中的可变布尔。

---

## 7. side_effect_evidence 信任模型（修复未定义证据）

### 7.1 两类证据必须分开

| 类别 | 回答的问题 | 允许用于 |
|---|---|---|
| **配置激活证据** | 配置版本是否提交/激活/服务准入 | C7-B 配置恢复（§4.3）、§7 状态派生 |
| **业务执行证据** | 某 `operation_id` 的外部副作用是否实际发生 | P6 业务恢复（§9） |

**禁止**：用配置版本存在推导业务副作用发生；用本地 Journal 无 RESULT 推导外部副作用未发生；用 signed Journal 有效推导外部业务执行真实（S9 原文）。

### 7.2 业务执行证据来源比较

| 来源 | 生成主体 | 存储位置 | 完整性/认证 | 绑定 | 可回滚 | 可重放 | 证明副作用发生 | 证明副作用未发生 |
|---|---|---|---|---|---|---|---|---|
| A 本地 Journal | Service | 独立 Journal SQLite（signed） | Ed25519 + 链（S2/S4/S5） | operation_id, binding_digest | 是（S3 同域） | 是（重放旧链） | 否（S9：记录器非执行证明） | 否（无 RESULT ≠ 未执行） |
| B ExecutionStore | Executor | executions 表（S14） | 本地 DB 约束 | operation_id, binding_digest | 是（S3） | 是 | 否（完成行仅证明本地记录）；无行不能证明未发生 | 否（无 IN_PROGRESS 行，S14） |
| C 外部状态查询接口 | 外部系统 | 外部 | `DEPLOY-UNKNOWN` | 需核实 | `DEPLOY-UNKNOWN` | 需防重放 | 条件（可信时） | 条件（新鲜性成立时） |
| D 外部签名执行回执 | 外部系统 | 外部 | 外部签名（`DEPLOY-UNKNOWN`） | 需绑定 operation_id/binding_digest | 需核实 | 需防重放 | 条件 | 否 |
| E 共享事务/外部幂等服务 | 外部+本地 | 外部 | 事务契约（`DEPLOY-UNKNOWN`） | operation_id 幂等键 | 需核实 | 需核实 | 条件 | 条件 |
| F 人工带外确认 | 管理员 | 带外 | 人工流程（`TODO`） | operation_id + 外部对象 | 依流程 | 依流程 | 条件 | 条件 |

**三条铁律**：
1. **证据缺失 ≠ 副作用未发生**：本地无 RESULT、Store 无行都不能证明外部未执行（S14/S16）。
2. **本地无 RESULT ≠ 外部未执行**：RESULT 在 dispatch 之后追加（S14），崩在两者之间时无 RESULT 但外部可能已执行。
3. **Journal 签名有效 ≠ 外部执行真实**：S9 原文明确 "Journal is a trusted recorder, not an execution-proof oracle"。

当前源码仅存在 A/B（`SRC`）；C/D/E 为 `DEPLOY-UNKNOWN`（S16 全库无接口）；F 为 `TODO`。

### 7.3 恢复判定表（业务执行层）

| 情况 | 恢复裁决 |
|---|---|
| 可信证据证明副作用已发生 | 不得再次自动执行；恢复原 Receipt（若 RESULT 在） |
| 可信证据证明副作用未发生 | 仅在证据模型与其新鲜性成立时，按 §9.5 受控后续动作 |
| 证据缺失 | `OUTCOME_UNKNOWN` |
| 证据无法验证 | `OUTCOME_UNKNOWN` |
| 证据与 operation_id 不匹配 | `RECOVERY_REQUIRED` |
| 证据发生冲突 | `RECOVERY_REQUIRED` |
| 外部查询不可用 | `OUTCOME_UNKNOWN` |
| 证据可能被回滚 | `OUTCOME_UNKNOWN` 或 `RECOVERY_REQUIRED` |

### 7.4 C7-B 与 P6 的边界

配置恢复（§4.3）**不再读取任何业务执行证据**；业务恢复（§9）读取配置恢复结果作为授权前置（通过 `activation_id`/`config_version` 绑定），但不反向写入配置恢复。若某业务操作是否发生会影响"是否允许用某配置版本继续服务"，这是**服务准入策略**（§5.3 第 4 项，业务层门控），不是"配置提交是否有效"——后者只由 §4.3 判定，不得塞入业务状态。

---

## 8. P6 业务执行与恢复协议（本轮最重要安全语义修复）

### 8.1 不可区分状态证明（任务包 §8.1）

考虑两种情况：

- **情况 A**：INTENT 已持久化，dispatch 尚未发生；
- **情况 B**：INTENT 已持久化，dispatch 已发生，但 RESULT 尚未写入。

逐项核对持久化痕迹（基线 `305a7d6`，`SRC` S14/S15/S2）：

| 维度 | 情况 A | 情况 B | 是否可区分 |
|---|---|---|---|
| Journal INTENT 条目 | signed INTENT 存在 | signed INTENT 存在 | **相同** |
| Journal RESULT 条目 | 无 | 无（崩在 RESULT 追加前） | **相同** |
| ExecutionStore `executions` 行 | 无（`execute()` 前无 INSERT，S14） | 无（INSERT 在 dispatch 完成、before_commit 之后，S14） | **相同** |
| `state` 字段 | 不存在 | 不存在（无 IN_PROGRESS/DISPATCHED，S14） | **相同** |
| 外部副作用 | 未发生 | 已发生（可能） | 仅外部系统知道 |
| dispatch capability `consumed` | 进程内存 | 进程内存（崩溃后丢失） | 崩溃后均不可见 |

**结论**：情况 A 与情况 B 在本地 Journal/ExecutionStore 的持久化状态**完全相同**。字段差异仅存在于进程内存（崩溃即丢失）和外部系统（本机无查询接口，S16）。因此：

> **恢复程序不能仅凭本地持久化状态区分"未 dispatch"与"已 dispatch"**。R3.2.2 §8 场景 3 "G2 replay 追平后按原 INTENT 继续"隐含假设了情况 A，缺乏证据支撑，本轮删除该默认。

差异是否由真实外部证据支撑：否（C/D/E 均 `DEPLOY-UNKNOWN`，S16）。崩溃后无外部证据时，恢复裁决为 `OUTCOME_UNKNOWN`（§8.4）。

### 8.2 三阶段分离（任务包 §8.2）

| 阶段 | 名称 | 允许操作 | 禁止操作 | 源码依据 |
|---|---|---|---|---|
| **R1** | Journal replay | 验证签名/摘要链/sequence；验证 INTENT/RESULT 顺序；验证 cursor 与 checkpoint；恢复本地状态 | **不产生外部业务副作用、不 dispatch** | S15 `_replay_behind` 原文 "NO dispatch occurs here" |
| **R2** | 执行结果判定 | 判断是否有 RESULT；判断是否有可信外部执行证据（§7.2）；判断能否查询外部状态；不确定 → `OUTCOME_UNKNOWN` | 不得假设"无 RESULT = 未执行" | S9/S14/S16 |
| **R3** | 后续业务动作 | 仅在明确证据与授权条件满足时，受控执行 | 不得仅因 replay 追平就自动 redispatch；不得自动生成新 operation_id 绕过不确定状态 | §7.3 判定表 + §8.4 |

R1 与 R3 之间**必须**经过 R2 的显式裁决；不得从 R1 成功直接跳到 R3 执行。这是本轮修复的核心语义断点。

### 8.3 默认保守恢复策略（任务包 §8.3）

对于已持久化 INTENT 但**无可信 RESULT 或外部执行证据**的情况：

- 裁决：`OUTCOME_UNKNOWN`；
- 保留原 INTENT（signed Journal，S2）；
- **禁止自动 redispatch**；
- **禁止自动创建新的 operation_id**（否则触发窗口 10 —— 不同 operation_id 触发相同业务动作）；
- 保留原始 `binding_digest`（S4/S5/S13）；
- 不重新签发"成功" Receipt（S9：NEVER re-sign）；
- 进入外部查询（若 C/E 存在，`DEPLOY-UNKNOWN`）或人工受控恢复（`TODO`）。

**条件升级方案**（不得写成已实现）：若外部系统提供可信幂等键（方案 A）、执行查询（方案 C）或共享事务（方案 E），且经独立审查确认契约，可把部分 `OUTCOME_UNKNOWN` 收敛为已知结果。当前 S16 明确这些接口在 `src/` 不存在，故一律 `DEPLOY-UNKNOWN`。

### 8.4 P6-B 拆分裁决（任务包 §8.4）

将 R3.2.2 的单一 P6-B 拆为三项，分别裁决：

| 子性质 | 定义 | ARCH 状态 | SRC 状态 | TEST 状态 | 外部依赖 | 最终裁决 |
|---|---|---|---|---|---|---|
| **P6-B1** | Journal replay 阶段不 dispatch | 支持（§8.2 R1） | 支持（S15 原文 NO dispatch） | 断言存在（本轮无 TEST-RUN） | 无 | **`ESTABLISHED_UNDER_ASSUMPTIONS`** |
| **P6-B2** | 存在不确定 INTENT 时不自动 redispatch | 支持（§8.3 默认保守） | 部分支持（S9 边界声明；但无外部查询接口 S16） | 断言存在（本轮无 TEST-RUN） | 无（保守策略本身不需外部） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（限本机策略；外部副作用真实性未证） |
| **P6-B3** | 有可信"未执行"证据后的受控执行 | 支持（§7.3 判定表） | 不支持（S16 无外部证据接口） | 无 | 外部证据 C/D/E（`DEPLOY-UNKNOWN`） | **`NOT_ESTABLISHED`**（依赖部署，非当前能力） |

**不得推导**：P6-B1 成立**不推出** P6-B2 成立；P6-B2 成立**不推出** P6-B3 成立。B1 是 replay 阶段行为，B2 是不确定状态下的恢复策略，B3 需要外部证据——三者是不同命题，分别裁决。

### 8.5 P6 崩溃矩阵（修正 R3.2.2 §7.2/§8）

每个场景：`PRECONDITION → EVENT → PERSISTED STATE → R1/R2/R3 裁决 → SERVICE DECISION`。

| # | 崩溃窗口 | PERSISTED STATE | R1 replay | R2 证据判定 | R3 后续动作 | SERVICE DECISION |
|---|---|---|---|---|---|---|
| 1 | INTENT 写前 | 无 Journal 痕迹 | 无条目 | 无需判定 | 新请求走正常流程 | 可重试（正常 dedup） |
| 2 | INTENT 写中 | 半帧残缺 | `TAIL_PARTIAL`（配置侧 §4.4 `RR`） | `OUTCOME_UNKNOWN`（业务侧） | 禁止自动 | 拒绝直到扫描确定 |
| 3 | INTENT 持久化、dispatch 前 | signed INTENT，无 RESULT，无 Store 行 | R1 追平（无 dispatch） | **不可区分 A/B（§8.1）→ `OUTCOME_UNKNOWN`** | **禁止"按原 INTENT 继续"**；禁止 redispatch | 受控恢复；需外部证据证明未执行才可按 §8.4 B3 |
| 4 | 执行中崩溃 | INTENT，外部副作用未知 | R1 追平 | `OUTCOME_UNKNOWN` | 禁止自动 | 人工核查（D 模型） |
| 5 | 副作用已发生、RESULT 未写 | INTENT + 外部副作用，无 RESULT | R1 追平 | `OUTCOME_UNKNOWN`（本地不可证） | 禁止自动；保留 INTENT | 人工核查外部结果；受控恢复 |
| 6 | RESULT 写中 | 半帧 RESULT | R1 校验残缺 | 幂等索引回退找原 Entry（S7 S6） | 幂等返回原结果（若能验证） | 视证据 |
| 7 | RESULT 已写、Receipt 未生成本地行 | RESULT 含 execution_receipt | R1 恢复原 receipt（S10） | RESULT 可信 | 返回原 Receipt，NEVER re-sign | 返回原 Receipt |
| 8 | Receipt 已生成、返回前 | Receipt 在 ExecutionStore | R1 追平 | Store 行可信 | 本地恢复原结果（S14） | 返回原 Receipt |
| 9 | 同 operation_id 重试 | 幂等索引 + signed Journal 有原 Entry（S7） | R1 命中原 Entry | 已执行 | 幂等返回，不 append | 返回原结果 |
| 10 | 不同 operation_id 同动作 | 新 operation_id 无幂等命中 | R1 无条目 | 无法识别相同业务动作 | **禁止自动合并/新 operation_id** | `OUTCOME_UNKNOWN`；人工核查 |
| 11 | 外部超时实际已执行 | INTENT，无 RESULT | R1 追平 | `OUTCOME_UNKNOWN`；外部查询（`DEPLOY-UNKNOWN`） | 禁止 redispatch | 人工 |
| 12 | 恢复中外部结果不可查 | INTENT 或残缺，无外部证据 | R1 追平 | `OUTCOME_UNKNOWN`（查询不可用） | 保留全部证据；禁止自动 | 必须人工介入 |

**与 R3.2.2 的关键差异**：场景 3 从"按原 INTENT 继续"改为"不可区分 → `OUTCOME_UNKNOWN` → 禁止继续"；场景 5/10/11/12 明确不得依赖不可观测状态；所有矩阵与 §8.4 裁决、§7.3 判定表、§15 性质表保持一致。

**覆盖核对**：INTENT 写前（1）、写中（2）、dispatch 前（3）、dispatch 中（4）、副作用成功无 RESULT（5）、RESULT 写中（6）、Receipt 恢复（7）、返回前崩溃（8）、同 operation_id（9）、不同 operation_id 同动作（10）、外部超时（11）、结果不可查（12）——全部覆盖，每场景给出 R1/R2/R3 三阶段裁决。

---

## 9. C7-A 标识与恢复扫描（关联复核，不重写）

### 9.1 保留项（R3.2.2 §9，本轮不变）

- `activation_id`：opaque string，仅相等比较 `==`，禁止 `<`/`<=`；
- `activation_sequence`：uint64 数值单调；
- `config_version`：uint64 单调不降；
- 中间损坏 fail closed；
- 并发快照无法证明 → `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`。

### 9.2 record_digest 修复后的前序链计算

R3.2.2 §4.2 前序链基于 `record_digest`。本轮 `record_digest` 定义改为 `SHA256(DOMAIN_RECORD || record_core)`（§3.2），前序链语义不变但计算输入更新：

```
frame[k].previous_record_digest == frame[k-1].record_digest
frame[1].previous_record_digest == GENESIS_DIGEST(trust_root)
```

校验落在 §4.3 步骤 4（`PREV_DIGEST_MISMATCH`）。由于 `record_digest` 不再含自身引用（§3.1），链不再循环。

### 9.3 状态事件与序列命名空间

- 状态事件（`SERVING_ADMITTED`，type 3）与 COMMIT（type 1）、WITNESS_ACK（type 2）**共用**同一 append-only 帧 `sequence`（§6.2），保证全序可审计。
- `activation_sequence` 与帧 `sequence` 是两个独立命名空间：前者标识配置激活顺序（E2），后者标识日志帧顺序（E2 `sequence` 字段，R3.2.2 §10.3）。二者数值可不同，不得互相推导。
- 恢复派生（§6.4）按帧 `sequence` 排序处理事件，按 `activation_id`/`config_version` 绑定，不用最大 `sequence` 直接推断服务状态。

### 9.4 固定 end_offset 与 generation 复核

| 关注点 | 本轮裁决 |
|---|---|
| 固定 `end_offset` 是否提供扫描快照 | 提供"日志终点"语义：只读 `end_offset` 之前的完整帧；之后写入不纳入本次扫描（`ARCH`）。但需 writer 锁配合排除扫描期写入（§4.1） |
| generation 是否与快照回滚一起被回滚 | 是（S3 本机无独立痕迹）；generation 复核只能检测"扫描期间 generation 变化"，**不能**检测整机快照回滚 → 后者须 D-P4 见证（`DEPLOY-UNKNOWN`） |
| writer lock 与 scan lock 是否循环依赖 | writer 锁在写路径获取（§4.2 步骤 1）；scanner 只读固定 `end_offset`、不获取 writer 锁、不阻塞 writer 提交（写只追加到 end_offset 之后）；二者无循环依赖（`ARCH`）。但若无法证明扫描期写入被有效排除 → `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`（§9.5） |

### 9.5 失败策略（保留并加强与本轮一致）

下列任一不得自动忽略，统一 `RECOVERY_REQUIRED`：不可解析帧、中间损坏、重复序号冲突、前序摘要不匹配、同版本不同配置、`activation_id`/`activation_sequence` 复用或冲突、未知版本/类型/密钥、`SERVING_ADMITTED` 冲突、无法确定扫描快照、不可信目录状态、**任意尾部残缺（本轮收紧，§4.4）**。

---

## 10. C10：完整 Schema（关联复核 + 消除自引用）

### 10.1 归层确认（任务包 §9.2）

| 字段 | 归层 | 理由 | 本轮变化 |
|---|---|---|---|
| `config_version` | E2 Activation State | 随激活由 ADMIN 清单推进，动态、单次激活生命周期（R3.2.2 §10.1） | 不变 |
| `commit_record_digest` | E3 Commit/Witness State | **本轮消除自引用**：改为"当前帧的物理 `record_digest`，由帧计算得出、不进入自身 payload"；后续帧通过 `previous_record_digest` 引用 | 从 payload 内字段改为帧级派生引用（§3.2） |
| `served_state` | 从不可变 COMMIT 移除 | 动态状态，改由事件派生（§6.1 方案 C） | 删除，替换为派生 `serving_state` |
| `first_side_effect_guard` | 从不可变 COMMIT 移除 | 运行时准入判据，非存储字段（§6.4） | 删除，替换为 §5.3 条件组合 |
| `SERVING_ADMITTED` 事件字段 | 新增至帧 payload（type 3） | 状态派生输入（§6.2） | 新增 |

### 10.2 完整 Schema 矩阵（重生成，无重复计数）

缩写：可变=是否可变；写入/验证=主体；生命=生命周期；摘要/签名=是否参与；扫描=是否用于恢复扫描。`派生`=由事件计算、非持久化字段。

| 层 | 字段 | 类型 | 可变 | 写入 | 验证 | 生命 | 摘要 | 签名 | 扫描 |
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
| E2 | `sequence` | uint64 | 是 | 激活主体 | 双端 | 单次帧 | 是（帧头） | 激活主体 | 是（§4.3） |
| E2 | `service_config_digest` | digest | 是 | 清单 | Service 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `executor_config_digest` | digest | 是 | 清单 | Executor 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `manifest_digest` | digest | 是 | 清单 | 双端 | 单次激活 | 是 | 清单签名 | 是（内容等价） |
| E2 | `decided_by` | string | 否（重部署变） | 决定文档 | 双端 | 决定 | 是 | `decided_by` | 是（验签） |
| E2 | `key_id` | string | 是（轮换） | ADMIN | 双端按 id 取公钥 | 密钥周期 | 否 | 按 id 验签 | 条件（fail closed） |
| E2 | `not_before` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（门控） |
| E2 | `expiry` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（撤销/租约） |
| E2 | `revocation_epoch` | uint64 | 是 | ADMIN/决定者 | 双端 | 撤销起点 | 是 | ADMIN/决定者 | 是 |
| E3 | `commit_record_digest` | digest | 是（帧级） | 帧计算 | 双端重算 | 单帧 | 是（链摘要） | 激活主体（间接） | 是（前序链） |
| E3 | `commit_state` | enum | 是 | 激活主体 | 双端 | 单次提交 | 是（payload） | 激活主体 | 是（状态判定） |
| E3 | `external_witness_id` | string\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `witness_counter` | uint64\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `witness_receipt` | bytes\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `joint_decision_digest` | digest | 是 | 决定者 | 双端 | 单次激活 | 是（payload） | 决定者 | 是（绑定） |
| E3 | `durability_level` | enum D-P0..D-P4 | 是 | 激活主体 | 双端 | 单次提交 | 是（payload） | 激活主体 | 是（声明等级） |
| E4* | `SERVING_ADMITTED.activation_id` | opaque string | 是 | 激活主体 | 双端 | 状态事件 | 是（payload） | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.activation_sequence` | uint64 | 是 | 激活主体 | 双端 | 状态事件 | 是 | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.config_version` | uint64 | 是 | ADMIN 清单 | 双端 | 状态事件 | 是 | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.joint_decision_digest` | digest | 是 | 决定者 | 双端 | 状态事件 | 是 | 决定者 | 是（绑定） |
| 派生 | `serving_state` | enum | 派生 | 恢复派生（§6.4） | 双端 | 运行时 | 否 | 否 | 否（由事件派生） |

> `E4*` = `SERVING_ADMITTED` 事件 payload 字段（用 E4 标记以区别顶层三层，仍属同一帧日志）；`joint_decision_digest`/`durability_level` 从 R3.2.2 的 `served_authorization` 嵌套中提出为 E3 顶层（因它们是帧 payload 的独立字段，非某嵌套对象的私有成员）。`派生` 字段不计入持久化字段总数。

### 10.3 字段重统计（无重复计数）

| 类别 | 字段 | 数量 |
|---|---|---|
| E1 Trust Root 顶层 | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State 顶层 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 13 |
| E3 Commit/Witness State 顶层 | commit_record_digest, commit_state, external_witness_id, witness_counter, witness_receipt, joint_decision_digest, durability_level | 7 |
| **持久化顶层合计** | | **26** |
| E4* 状态事件 payload 字段 | activation_id, activation_sequence, config_version, joint_decision_digest（均为对 E2/E3 同语义值的引用，作为事件实例单列） | 4 |
| **全部持久化字段（含事件实例）** | 26 + 4 | **30** |
| 派生（不计入） | serving_state | 0 |

**与 R3.2.2 的差异**：R3.2.2 顶层 25 / 全部叶子 35（`served_authorization` 11 嵌套字段）。本轮删除 `served_authorization` 对象及其内部 `served_state`/`first_side_effect_guard`/`commit_record_digest`（自引用）等嵌套，把 `joint_decision_digest`/`durability_level` 提升为 E3 顶层，新增 `SERVING_ADMITTED` 事件 4 字段。计数纪律：`activation_id`/`activation_sequence`/`config_version`/`joint_decision_digest` 在 E2/E3/E4* 中是**同一语义值的实例引用**，按存储位置分别列出但不重复计为不同实体（30 为字段实例总数）。派生状态 `serving_state` 不计入。

---

## 11. C8/P3/P3′ 与 C9 状态（保持）

### 11.1 P3 / P3′（保持 R3.2.2 §11）

- **P3**（原始强实时双端 ACTIVE）：保持 `NOT_ESTABLISHED`，原义不修改。
- **P3′**（租约内有界陈旧性）：保持 `DESIGN_CANDIDATE`，不冒充 P3，不作为系统放行已证依据。R3.2.2 §11.2 的 10 项要素仍未验证（`TODO`）。

### 11.2 C9 Windows ACL（保持 R3.2.2 §12，本轮不重写）

- `DaclView` 不保留 ACE 顺序（`SRC` S11）；
- L1-b/L2/L3 未经实测，`UNKNOWN`；真实 Windows 多账户隔离测试未执行，本轮无 `TEST-RUN`；
- canonical ordering 源码扩展仍为 `TODO`；不声称 Windows 有效权限已验证。

本轮仅更新交叉引用：帧字段 `durability_level` 采用 D-P0–D-P4（§5.4），与 §10.2 一致；C9 结论不受本轮 Schema 变更影响。

---

## 12. 安全性质与持久性总表

### 12.1 持久性故障模型（D-P0–D-P4）

| 编号 | 故障模型 | 保证 | 不保证 | 状态 |
|---|---|---|---|---|
| **D-P0** | 进程崩溃 | 已 flush 完整帧可读；§4.3 前缀重建；尾部残缺可识别并保守 `RR` | 内存未落盘态；半帧 | **`ESTABLISHED`（`ARCH`，进程崩溃模型内）** |
| **D-P1** | OS 崩溃 | flush 成功则内容预期保留（未实测，S16） | 目录项持久化、未 flush 写入 | **`UNKNOWN`** |
| **D-P2** | 突然断电 | 仅 FUA+目录项落盘+电源故障实测通过才成立（本轮无） | 一般本地写入掉电持久 | **`NOT_ESTABLISHED`** |
| **D-P3** | 快照/管理员回滚 | 本机无保证（S3） | 已提交不可回退、曾服务痕迹 | **`NOT_ESTABLISHED`** |
| **D-P4** | 见证失效/冲突 | 见证可信时可检出 D-P3 | 见证失陷/分区不可用 | **`DEPLOY-UNKNOWN`/`NOT_ESTABLISHED`** |

### 12.2 安全性质（P1–P6，含拆分）

| 性质 | 定义 | 依赖 | 证据 | 状态 |
|---|---|---|---|---|
| **P1** | 已提交版本不可回退 | 持久性模型；§4.3 扫描；min_base | `ARCH`/`SRC`/`UNKNOWN` | D-P0 内 `ESTABLISHED`；D-P1+ `NOT_ESTABLISHED` |
| **P2** | 实际配置绑定共同决定 | 双端摘要、不可变快照 | `ARCH` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P3** | 原始强实时双端 ACTIVE | 实时协调 | `ARCH` | **`NOT_ESTABLISHED`** |
| **P3′** | 租约内有界陈旧性 | 时钟/租约/密钥 | `ARCH` | **`DESIGN_CANDIDATE`** |
| **P4** | 激活决定不可重放 | sequence/epoch/签名/activation_sequence | `ARCH`/`SRC` | 协议层 `ESTABLISHED`；整机回滚 `UNKNOWN` |
| **P5** | 未知密钥或版本 fail closed | Trust Root key 状态机 | `ARCH`/`SRC` | 协议层 `ESTABLISHED`；实现 `TODO` |
| **P6-A** | 本地 operation_id 不重复提交 | Journal 幂等索引 + signed 回退（S7） | `SRC`/`TEST` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P6-B1** | Journal replay 不 dispatch | R1 阶段（S15） | `SRC`/`TEST` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P6-B2** | 不确定 INTENT 不自动 redispatch | R2/R3 保守策略（§8.3） | `SRC` 边界（S9） | `ESTABLISHED_UNDER_ASSUMPTIONS`（本机策略） |
| **P6-B3** | 有可信未执行证据后的受控执行 | 外部证据 C/D/E（`DEPLOY-UNKNOWN`） | `ARCH`/`SRC`（S16 无接口） | **`NOT_ESTABLISHED`** |
| **P6-C** | 外部副作用 exactly-once | 外部幂等/事务/查询（`DEPLOY-UNKNOWN`） | `DEPLOY-UNKNOWN`/`SRC`（S9 否认） | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| **P6-D** | Receipt 与实际业务结果一致 | 外部结果查询/绑定 | `ARCH`/`SRC`/`DEPLOY-UNKNOWN` | `ESTABLISHED_UNDER_ASSUMPTIONS`（限 Journal/Receipt 一致；外部真实结果未证） |

### 12.3 不得推导清单（硬边界）

- P6-A 成立 **不推出** P6-C（本地 Journal 幂等 ≠ 外部副作用 exactly-once）；
- P6-B1 成立 **不推出** P6-B2，P6-B2 **不推出** P6-B3；
- Receipt 签名有效（S13）**不推出** 外部业务结果真实（S9）；
- Journal 完整性（S2）**不推出** 外部执行真实性（S9）；
- 配置 Commit Point（§5）**不推出** 副作用 exactly-once；
- P3′ **不推出** P3；
- `TEST` 断言存在 **不等于** `TEST-RUN`（本轮无测试运行）。

---

## 13. 综合故障时序矩阵（5 要素）

格式：`PRECONDITION → EVENT → PERSISTED STATE → RECOVERY DECISION → SERVICE DECISION`。

### 13.1 C7-B 配置持久化故障矩阵

| # | PRECONDITION | EVENT | PERSISTED STATE | RECOVERY DECISION | SERVICE DECISION |
|---|---|---|---|---|---|
| C1 | 无新配置 | commit 写前进程崩溃 | 旧帧完整，新版本仅内存 | 前缀止旧版 | 按旧版门控 |
| C2 | 无新配置 | commit 部分写进程崩溃 | 尾部残缺 | `TAIL_PARTIAL_PRESENT` → `RR`（§4.4 收紧） | 拒绝，受控恢复 |
| C3 | 旧版 ACTIVE | commit 写中 OS 崩溃 | 帧完好或缺失（D-P1 `UNKNOWN`） | 完好纳入；缺失止旧版且不可区分 | 完好按新版；否则 fail closed |
| C4 | 旧版 ACTIVE | 完整帧 append+flush 后崩溃 | 完整帧 | 前缀含新 COMMIT → `READY@新版` | 门控通过后服务新版 |
| C5 | 完整帧 | 中间帧损坏 | 中间损坏 | `RECOVERY_REQUIRED`（不跳过） | 拒绝 |
| C6 | 完整帧 | 两 writer 并发 append | sequence 分叉/dup | `FORK_AT_SEQUENCE`/`DUP_SEQUENCE` → `RR` | 拒绝 |
| C7 | 多实例 | 第二实例尝试写 | 取锁失败 | 无新帧；第二实例 fail closed | 拒绝该实例写入 |
| C8 | 新版 ACTIVE | 整机快照回滚（D-P3） | 帧与痕迹一并回退 | 本机止旧版，不可检测曾服务新版 | 错误按旧版（边界外 `NOT_ESTABLISHED`） |
| C9 | 管理员权限 | 删最高帧/回滚文件 | 痕迹消失 | 本机不可检测（`UNKNOWN`） | 边界外；须带外核对 |
| C10 | 采用见证 | 见证计数 > 本地最高 sequence | 本地旧、见证新 | 检出回滚 → `RR` | 拒绝 |
| C11 | 采用见证 | 见证不可用/失陷（D-P4） | ack 缺失/冲突 | `RR` | fail closed |
| C12 | 尾部残缺 | 残缺帧对应版本有副作用 | 残缺帧 + 外部副作用 | `TAIL_PARTIAL_PRESENT` → `RR`（不再用业务证据放行） | 拒绝；人工核对 |
| C13 | 状态事件 | 同 activation 两个 SERVING_ADMITTED | 事件冲突 | `SERVING_EVENT_CONFLICT` → `RR` | 拒绝 |
| C14 | 恢复 | COMMIT 与 SERVING_ADMITTED 的 activation 绑定不一致 | 绑定冲突 | `RR`（§6.2 绑定校验） | 拒绝 |

### 13.2 P6 业务副作用恢复矩阵

见 §8.5 完整 12 场景表（含 R1/R2/R3 三阶段裁决）。

### 13.3 覆盖核对

普通进程崩溃（C1/C2、§8.5-1/2）、OS 崩溃（C3、§8.5-2/6）、部分写入（C2/§8.5-2/6）、中间记录损坏（C5）、并发写入（C6）、多 Service 实例（C7）、快照回滚（C8）、恶意管理员（C9）、Journal 重放（§8.5-3/9/10）、外部超时（§8.5-11）、已执行响应丢失（§8.5-11）、重复 operation_id（§8.5-9）、不同 operation_id 同动作（§8.5-10）、Receipt 丢失（§8.5-7）、外部结果不可查询（§8.5-12）、人工恢复冲突（§8.5-10/12）、状态事件冲突（C13/C14）——全部覆盖，每场景给出完整 5 要素，未用笼统 fail closed 代替推演。

---

## 14. R3.2.2 → R3.2.3 差异表

| 维度 | R3.2.2 | R3.2.3 | 性质 |
|---|---|---|---|
| record_digest | payload 内含自引用 `commit_record_digest` | 单向链 `payload→payload_digest→record_core→record_digest→signature`；当前摘要不进自身 payload | C7-B 核心 |
| signature 边界 | payload 内变长 base64 字段 | 帧尾定长 64 字节 raw Ed25519，不嵌 payload | C7-B 核心 |
| 帧 magic | `IAM1` | `IAM2`（旧帧按未知版本处理） | 编码 |
| 长度语义 | `record_length` 边界不明 | 唯一：`record_length = 193 + payload_length`，含 header+signature+marker | 编码 |
| 尾部残缺 | 无副作用证据则保留 last valid | 一律 `RECOVERY_REQUIRED`（删除业务证据依赖） | C7-B/P6 边界 |
| served_state/first_side_effect_guard | 不可变 COMMIT 内的动态字段 | 从 COMMIT 移除，改派生 `serving_state` + `SERVING_ADMITTED` 事件 | 状态生命周期 |
| side_effect_evidence | 无定义的证据来源 | 6 来源信任模型 + 判定表 | C7-B/P6 核心 |
| 配置恢复签名 | `recover_config(..., side_effect_evidence)` | 删除业务证据参数 | 分离 |
| INTENT 无 RESULT | 场景 3 "按原 INTENT 继续" | 不可区分 → `OUTCOME_UNKNOWN` → 禁止继续/redispatch | P6-B 核心 |
| P6-B | 单一状态 | 拆 B1/B2/B3，分别裁决，禁止互相推导 | P6 |
| P6-C | `NOT_ESTABLISHED` | `NOT_ESTABLISHED`（不变） | 诚实性 |
| C7-A 前序链 | 基于 §4.2 digest | 基于新 `record_digest`（§3.2），链语义不变 | 关联 |
| C10 计数 | 顶层 25 / 叶子 35 | 顶层 26 / 持久化含事件 30 / 派生不计 | Schema |
| P3/P3′ | NOT / DESIGN_CANDIDATE | 不变 | 保持 |
| C9 | L1-b/L2/L3 UNKNOWN | 不变 | 保持 |
| 最终状态 | `READY_FOR_R3_2_2_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_3_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述 R3.2.3 相对 R3.2.2 的设计差异，不表示 R3.2.2 已通过或已被重置。

---

## 15. 未决问题与部署依赖

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | Windows 文件 API（WriteFile/FlushFileBuffers/LockFileEx）帧完整/掉电/锁语义（S16 无实现） | `UNKNOWN`/`TODO` | D-P0/D-P1 |
| Q2 | 外部单调见证服务是否部署、可信、可用 | `DEPLOY-UNKNOWN` | D-P3/D-P4 |
| Q3 | TPM 实际能力（NV 计数寿命/隔离/物理模型） | `UNKNOWN` | 不采用；需 TCG 规范核实 |
| Q4 | 单写者锁在 Windows 的可验证实现与 stale 恢复 | `UNKNOWN`/`TODO` | §4.1 |
| Q5 | 并发快照 `end_offset` + generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | §9.4 |
| Q6 | 外部业务副作用是否支持 operation_id 幂等/事务/查询（S16 无接口） | `DEPLOY-UNKNOWN` | P6-B3/P6-C；C/D/E 方案前提 |
| Q7 | 外部超时后真实执行结果的查询接口 | `DEPLOY-UNKNOWN` | §8.5-11/12 |
| Q8 | 人工核查与受控恢复流程设计 | `TODO` | §8.3 D 模型必需 |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 L1-b/L2/L3 |
| Q10 | 强实时 P3 的同步屏障/共识机制 | `NOT_ESTABLISHED`/`TODO` | P3 原始目标 |
| Q11 | P3′ 十项要素定义与实现部署验证 | `DESIGN_CANDIDATE`/`TODO` | §11.1 |
| Q12 | 生产装配（信任根/帧编码/状态事件/门控实际调用点） | `DEPLOY-UNKNOWN`（`SRC`: `PRODUCTION_WIRING_ABSENT`） | 全部保证实现前提 |
| Q13 | 帧编码（§3）、状态事件（§6）、配置恢复（§4.3）、三阶段恢复（§8.2）的实现 | `TODO` | 本轮为设计，均未实现 |

---

## 16. 下一轮独立审查清单

建议优先攻击（按本轮核心缺陷排序）：

1. **§3.2 单向计算链**：`record_digest` 是否真的无自引用？`payload_digest`/`record_digest`/`signature` 输入是否还有任何反向依赖？`commit_marker` 放入 `record_core` 是否引入新循环？
2. **§3.3 帧布局**：`record_length = 193 + payload_length` 偏移表是否自洽？签名边界（定长 64 + 帧尾 + 总长）是否真无歧义？超长/溢出/截断分类是否完备？
3. **§4.3/§4.4 配置恢复**：删除业务证据参数后，尾部残缺一律 `RR` 是否过度牺牲可用性且未引入新的错误放行路径？前序链用新 `record_digest` 是否一致？
4. **§6 状态生命周期**：方案 C 的 `SERVING_ADMITTED` 事件是否真能无歧义派生 `serving_state`？`first_side_effect_guard` 删除后准入条件组合是否完整？`serving_state` 是否被任何段落误用于推导副作用发生？
5. **§7 side_effect_evidence**：6 来源模型是否准确？"证据缺失 ≠ 副作用未发生"是否贯穿全文？配置恢复与业务恢复是否真的分离（无隐藏调用）？
6. **§8.1 不可区分证明**：S14/S15/S16 是否真能支撑"本地持久化状态相同"的结论？是否存在本机可见但本轮遗漏的区分字段？
7. **§8.2/§8.5 三阶段与矩阵**：场景 3 从"继续"改为"`OUTCOME_UNKNOWN`"是否与 S15 "NO dispatch" 一致？R1→R3 是否还有隐式直跳？P6-B1/B2/B3 是否被互相推导？
8. **§10 Schema**：字段计数（26/30/派生不计）是否无重复/遗漏？`commit_record_digest` 帧级派生是否与 §3.2 完全一致？E4* 事件字段是否与 E2/E3 语义重复？
9. **§12 性质表**：P6-C `NOT_ESTABLISHED`、P3 `NOT_ESTABLISHED`、P3′ `DESIGN_CANDIDATE`、P6-B3 `NOT_ESTABLISHED` 是否与论证一致？"不得推导清单"是否有遗漏？
10. **证据纪律**：是否把 `TEST` 写成 `TEST-RUN`、把 `ARCH` 写成 `SRC`、把 signed Journal 写成业务执行真实、把设计候选写成已证明性质？本轮无测试运行是否如实？

---

## 17. 证据分类、权威参考与最终状态

### 17.1 证据分类汇总

| 分类 | 覆盖内容 |
|---|---|
| `SRC` | §2.3 的 S1–S16（基线 `305a7d6`，本轮 `git show` 实读）：S1–S13 沿用 R3.2.2 并复核；新增 S14（execution_store state 约束与 dispatch 时机）、S15（_replay_behind NO dispatch）、S16（全 src 无外部查询/幂等/共享事务接口） |
| `TEST` | R5 既有测试断言（本文件引用但未新增/运行） |
| `TEST-RUN` | **无**；本轮未运行任何测试 |
| `ARCH` | §3–§13 全部协议设计、帧编码、恢复算法、状态派生、证据模型、三阶段恢复、故障推演 |
| `UNKNOWN` | Windows 文件锁/flush/rename 掉电语义、外部系统幂等/查询能力、TPM/见证、C9 L1-b/L2/L3、快照可检测性、跨机时钟 |
| `TODO` | 帧编码/单写者锁/状态事件/配置恢复/三阶段恢复实现、人工恢复流程、DaclView 顺序扩展、密钥装配 |
| `DEPLOY-UNKNOWN` | 见证/TPM/密钥安装、外部副作用系统能力、生产装配（`PRODUCTION_WIRING_ABSENT`） |

### 17.2 权威参考

- C9 Windows 语义沿用 R3.2 §13.2 已核实的 Microsoft 官方文档（MS-DTYP 2.5.3.2、How AccessCheck Works、Order of ACEs in a DACL）；本轮未重新联网核查，未新增声称。
- P6 的 exactly-once 否定结论以源码 S9 原文 "No G1b / exactly-once / execution-truth claims" 为据，不依赖外部未核实资料。
- 未核实条款（TCG TPM NV 单调计数器能力、Windows 文件 API 掉电契约）标 `UNKNOWN`，不编造引用。

### 17.3 最终边界声明

- 本轮**仅新增本文件**；未修改源码、测试、R3/R3.1/R3.2/R3.2.1/R3.2.2 规范、独立审查报告；未切分支、未 reset/clean/rebase、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- R3.2.2 的独立审查结论不变；本文件不是对 R3.2.2 的覆盖或翻案；R3.1 的 `REJECTED` 不变。
- 本文件是**设计协议语义修复**，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，**不提供 exactly-once**。
- 保持：`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、H1′/H2 `DESIGN_HOLD` 未解除。
- **最终状态：`READY_FOR_R3_2_3_INDEPENDENT_REVIEW`**。不进入生产装配，不进入 R-B/R-C，不宣称生产级安全。完成后停止，等待独立审查。
