# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.4

**统一 Executor 配置信任协议规范（R3.2.4 定向阻断修复版）**

- **目标状态**：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`
- **固定项目定位**：Privacy-Preserving and Verifiable Authorization for Multi-Agent IAM Systems。
- **性质**：纯协议设计修订；仅新增本文档一份，不修改源码、测试、R3/R3.1/R3.2/R3.2.1/R3.2.2/R3.2.3 规范或任何独立审查报告；本轮不运行代码测试。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.3.md`（Blob `5b7e1554d6aec8ea7b244d825a3bf1cb41bba740`，849 行）。R3.2.3 独立审查的 `REJECTED` 结论与本任务包给出的五项阻断问题为唯一修订对象；R3.2.3 整体设计保留。
- **仓库基线**：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，BASE `c3bdc910dfd3639933655f47a4250e6dd42f53b7`，parent `4ed83fdc2c2249280f708f4fc2fad7aea6a5ea08`。
- **R-A2 历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有 `SRC` 均经 `git show 305a7d6:<path>` 本轮实际读取，未用当前 HEAD 替代）。
- **证据等级**：`SRC` 源码事实 / `TEST` 测试源码断言 / `TEST-RUN` 实际运行结果（**本轮无**）/ `ARCH` 协议设计与逻辑推论 / `UNKNOWN` 缺证据 / `TODO` 未实现 / `DEPLOY-UNKNOWN` 依赖部署。

> **边界声明（先行）**：本文件是设计协议阻断修复，不是实现，不是形式化证明，不是审查通过，不是生产部署就绪。完成本文件仅表示可进入下一轮独立设计审查。**不**解除 H1′/H2 `DESIGN_HOLD`；**不**代表 P6-C 或 P3 已成立；**不**代表存在 exactly-once 能力。

---

## 1. 执行摘要与本轮修改边界

### 1.1 保留项（不推倒重来）

R3.2.3 中经本轮复核仍成立的设计，原样保留或仅作交叉引用更新：

| 保留项 | R3.2.3 位置 | 说明 |
|---|---|---|
| 单向摘要链 `payload→payload_digest→record_core→record_digest→signature` | §3.2 | 无循环；本轮仅补域分离常量精确字节值（§5.3） |
| 帧布局偏移量表与唯一长度语义 | §3.3 | `record_length = 193 + payload_length` 保留；本轮补 `MAX_RECORD_LEN` 归属（§5.4） |
| 尾部残缺一律 `RECOVERY_REQUIRED` | §4.4 | 删除业务证据依赖的裁决保留 |
| 配置授权状态与业务执行状态分离 | §6.3、§7 | 保留硬边界；本轮强化绑定与门控 |
| `side_effect_evidence` 6 来源信任模型 | §7.2 | 保留；本轮不重写 |
| 三阶段 R1/R2/R3 分离 | §8.2 | 保留；本轮细化 RESULT 中断场景 |
| P6-A/B1/B3/C/D 裁决与 P3/P3′/C9 状态 | §8.4、§11、§12 | 保留；**仅 P6-B2 重估（阻断 4）** |
| `activation_id`/`activation_sequence`/`config_version` 三类标识 | §9.1 | 保留 |

### 1.2 五项阻断修复（唯一修订对象）

| # | 阻断问题 | R3.2.3 位置 | 根因 | R3.2.4 修复位置 |
|---|---|---|---|---|
| **1** | `recover_config()` 未按帧类型执行独立字段验证 | §4.3 | 所有帧共享一套通用循环，只在 type==1 时查 `config_content_identity`；WITNESS_ACK 被误要求 activation/config 字段，SERVING_ADMITTED 绑定未校验 | §4（帧类型 Schema + 类型分派恢复伪代码 + 类型验证故障矩阵） |
| **2** | `SERVING_ADMITTED` 与有效 COMMIT 绑定不完整 | §6.4 | `derive_serving_state` 只按 `activation_id` 查找，未校验引用 COMMIT 摘要、event 顺序、joint_decision 绑定、签名来源 | §7（强制前置决定 + 完整 validate_* 定义 + 冲突重复处理 + 首次副作用准入 8 条件） |
| **3** | Configuration Commit Point 与 First Side-effect Admission Gate 未严格分离 | §5.1（8 项混在一表） | 配置成立条件与副作用准入条件混列，状态未区分 | §6（两概念独立定义 + 7 状态转换图 + 合法/禁止转换） |
| **4** | P6-B2 状态与实际源码证据不匹配 | §8.4、§12.2 | 标 `ESTABLISHED_UNDER_ASSUMPTIONS`（本机策略），但源码 `execute_with_journal` 在不可区分状态下存在自动 redispatch 路径 | §8.1–§8.3、§14.2（ARCH/SRC/TEST-RUN 三层重估，P6-B2 SRC 不成立） |
| **5** | RESULT 写入中断场景未按真实持久化状态裁决 | §8.5 场景 6/7/8 | 场景简化为"幂等回退找原 Entry"，未按 9 步真实顺序区分四类持久状态 | §9（真实 9 步顺序 + A/B/C/D 四类状态 + 15 场景矩阵） |

### 1.3 本轮最重要的三个边界

> **三个边界必须分清，不能互相代替**：
> 1. **配置提交成立**（Configuration Commit Point）：配置记录链自身的可验证性——只回答"配置是否已提交"。
> 2. **服务准入成立**（SERVING_ADMITTED + 门控）：配置是否允许 Service/Executor 接受并执行该版本请求。
> 3. **业务副作用已经发生**（P6 执行状态）：某个 `operation_id` 的外部副作用是否真实发生——本机通常无法证明。

配置提交成立不推出服务准入成立；服务准入成立不推出副作用已发生或未发生；本地无 RESULT 不推出外部未执行。

### 1.4 审查问题 → 修订位置映射

| 审查发现 | R3.2.3 位置 | 根本问题 | R3.2.4 位置 | 验收 |
|---|---|---|---|---|
| 帧类型验证缺失 | §4.3 | 通用循环不按类型分派；字段要求张冠李戴 | §4.2–§4.4 | 类型分派伪代码 + 逐类 Schema + 故障矩阵 |
| SERVING_ADMITTED 绑定弱 | §6.4 | 仅 activation_id 查找 | §7.2–§7.4 | 6 项 validate_* 全定义 + 强制前置 |
| CommitPoint/准入混同 | §5.1 | 两概念混列 | §6.1–§6.4 | 独立定义 + 状态机 |
| P6-B2 状态虚高 | §8.4 | 未核对源码全局门控 | §8.1–§8.3、§14.2 | SRC 层 NOT_ESTABLISHED |
| RESULT 中断场景失真 | §8.5 | 未按 9 步顺序/四类状态 | §9.1–§9.4 | 15 场景 + 真实顺序核对 |
| Writer/sequence 矛盾 | §3.4 | WITNESS_ACK 写主体=外部见证，却假设本地单 writer 保证全局 sequence | §5.2 | 单一物理 Writer，见证只签回执 |
| 域分离常量抽象 | §3.2 | 只写名称无字节值 | §5.3 | 精确字节值 + 版本规则 |
| MAX_RECORD_LEN 归属不明 | §3.3 | "建议 1 MiB 配置常量" | §5.4 | 协议固定常量 + 一致验证 |
| D-P0 定位 | §12.1 | 标 `ESTABLISHED(ARCH)` 未说明层次 | §14.1 | 明确为协议假设/设计模型，非源码/测试/部署 |
| commit_record_digest 可变标记 | §10.2 | 标"可变（帧级）"与"不可变派生值"冲突 | §12.2 | 修正为不可变派生 |

---

## 2. 固定源码基线与证据分类

### 2.1 证据分类（全文强制）

| 等级 | 含义 | 约束 |
|---|---|---|
| `SRC` | 固定基线 `305a7d6` 源码事实 | 仅用于 §3 表；设计对象（帧/commit/事件/证据模型/门控）不得标 `SRC` |
| `ARCH` | 协议设计与逻辑推导 | 不是实现，不是形式化证明 |
| `TEST` | 测试源码断言存在 | 本轮未新增/运行；引用须注明来源 |
| `TEST-RUN` | 实际运行结果 | **本轮无** |
| `UNKNOWN` | 当前无法确认 | Windows/掉电语义、外部系统能力、快照可检测性 |
| `TODO` | 未来实现或验证 | 帧编码/状态事件/恢复/门控/人工流程实现 |
| `DEPLOY-UNKNOWN` | 生产或外部系统未验证 | 见证/TPM/密钥安装、外部副作用幂等与查询能力 |

**硬规则**：不把设计写成实现；不把 `TEST` 写成 `TEST-RUN`；不把 `append`/`flush`/`rename`/DB `COMMIT` 成功写成掉电持久；不把 signed Journal 存在写成业务执行真实；不把 P6-B1 成立写成 B2 成立，不把本机策略写成 SRC 全局门控成立；不把设计候选写成已证明性质。

### 2.2 系统模型

- **三方**：配置管理员（ADMIN/决定者）、Service、Executor；外部业务副作用系统（能力 `DEPLOY-UNKNOWN`）。
- **双存储 + 外部系统**：配置 Commit Journal（本轮 §4–§7 对象，append-only）与业务 Journal/ExecutionStore（R5 已有，S2–S10）；二者**不做跨存储原子假设**（S9 原文）。
- **信任边界**：本机软件不抵抗 OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（S3）。

### 2.3 固定源码事实（基线 `305a7d6`，本轮 `git show` 实读）

沿用 R3.2.3 §2.3 的 S1–S16（本轮已复核），本轮新增 4 项（S17–S20），均直接支撑五项阻断修复：

| # | 符号 / 位置 | 事实 | 等级 |
|---|---|---|---|
| S17 | `execution_store.py:75-135` `_execute_once_body` | 真实顺序：`row=SELECT` dedup → 无行则 `result=execute()`（外部 dispatch）→ `receipt=make_receipt()` → `before_commit(receipt)`（追加 Journal RESULT）→ `INSERT INTO executions` → `con.commit()`。`before_commit` 异常传播并回滚整个事务。docstring 原文：该事务模式 "safe only for deterministic local functions with no external side effects. Do not use this transaction pattern for network/API tools" | `SRC` |
| S18 | `execution_store.py:52-73` `write_transaction` | `BEGIN IMMEDIATE` 在 dedup/Journal 查询/G2/INTENT/dispatch/RESULT/local commit 之前获取，覆盖至 commit/rollback；docstring 原文 "This gives shared-store serialization only, never G1b"，且 "there is no cross-store atomicity between it and this transaction" | `SRC` |
| S19 | `journal_backed_executor.py:1012-1200` `execute_with_journal` | 唯一带恢复门控的编排入口，顺序：`verify_integrity` → `judge_g2_state`（DIVERGED/ROLLBACK_SUSPECTED 拒绝；BEHIND 则 `_replay_behind`）→ local status 查（命中则 reconcile 后返回原 receipt）→ `get_entry(RESULT)`（命中则 recover+reconcile 后返回）→ `append_intent` → `execute_e1(dispatch)`。`g2=="OK"` 且 local status 为 None 且 RESULT 查询为 None 时，**流程继续到 append_intent 与 dispatch** | `SRC` |
| S20 | `executor.py:44-60,327-395,424-432` | `_dispatch_and_seal` 是唯一调用 `registry.dispatch` 的点，由 one-shot `_DispatchCapability` 门控（module-private seal，绑定 binding_digest + receipt_digest，consume 后置 consumed）；E1 模式下 `execute()` 被禁用（"only execute_e1() may dispatch"）。全 `src/` grep：`registry.dispatch` 仅 1 处（executor.py:395），`execute_with_journal` 仅定义 1 处、`execute_e1` 调用仅 1 处（journal_backed_executor.py:1151） | `SRC` |

**由 S17–S20 直接得出的边界**：
1. 外部 dispatch（`execute()`）发生在任何本地完成行 INSERT **之前**（S17），故"dispatch 已执行"与"RESULT 未写"之间无本地持久痕迹。
2. 本机存在**自动 redispatch 路径**（S19）：不可区分状态下 `execute_with_journal` 未停下，而是继续 `append_intent`（幂等返回原 INTENT）+ `execute_e1`（再次 dispatch）。这直接决定 P6-B2 的 SRC 状态（§8.1–§8.2）。
3. dispatch 入口是统一的（S20：唯一编排 + 唯一物理 dispatch 点 + E1 禁用普通 execute），故"增加一道恢复门控"在架构上可行——但**当前尚未实现**（`TODO`），不能写成 SRC 已成立。

---

## 3. R3.2.3 五项阻断问题的独立复核

本轮不依赖 R3.2.3 自评，逐项独立确认：

| 阻断 | 独立复核结论 | 依据 |
|---|---|---|
| 1 帧类型验证 | **成立**：R3.2.3 §4.3 步骤 4 对**所有**帧读 `fr.config_version`/`fr.activation_sequence`，但 §3.4 明确 WITNESS_ACK 由见证服务写、语义为外部计数确认，不携带配置字段 → 字段要求与帧语义矛盾；步骤 4 只在 type==1 时算 `config_content_identity`，但对 type 2/3 的专属字段（见证 counter/receipt、事件绑定摘要）**零校验** | R3.2.3 §3.4/§4.3 原文 |
| 2 SERVING_ADMITTED 绑定 | **成立**：R3.2.3 §6.4 `derive_serving_state` 只按 `activation_id` 过滤 type 3 帧，未引用 COMMIT 摘要、未校验 config_version/joint_decision_digest 绑定、未校验事件 sequence 位于 COMMIT 之后、未单独验签 | R3.2.3 §6.4 原文 |
| 3 CommitPoint/准入混同 | **成立**：R3.2.3 §5.1 把 8 项条件列在同一"Commit Point 逐项先后"表，其中第 7/8 项（配置激活准入、首次副作用准入）本属后续门控，不是配置提交条件；§6.4 派生的 serving_state 与 §5.3 副作用准入未形成独立状态机 | R3.2.3 §5.1/§5.3/§6.4 |
| 4 P6-B2 状态 | **成立**：R3.2.3 §8.4 标 `ESTABLISHED_UNDER_ASSUMPTIONS`（"限本机策略"），但 S19 显示本机编排入口在不可区分状态下继续 dispatch → 本机策略本身在源码中**未被实现为全局门控**；R3.2.3 未核对 `execute_with_journal` 的分支走向 | S19 + R3.2.3 §8.4 |
| 5 RESULT 中断场景 | **成立**：R3.2.3 §8.5 场景 6"幂等索引回退找原 Entry（S7 S6）"、场景 7"R1 恢复原 receipt"未区分 `before_commit` 之后/INSERT 之前/COMMIT 之前的真实状态，也未处理 RESULT 半帧与 binding 不匹配 | S17 + R3.2.3 §8.5 |

---

## 4. 阻断修复 1：帧类型 Schema 与 `recover_config()` 类型分派

### 4.1 帧类型 Schema（每类独立，禁止共享一套字段简化解析）

所有帧共享 §5 的公共帧头（magic/version/type/header_length/record_length/sequence/previous_record_digest/payload_length）与帧尾摘要/签名；**payload 内字段按类型严格区分**。以下列出 payload 的必需/可选/禁止字段。

#### 4.1.1 type 1 = COMMIT（配置提交）

| Tag | 字段 | Value 编码 | 类别 | 约束/绑定 |
|---|---|---|---|---|
| 1 | `activation_id` | UTF-8 原始字节 | 必需 | 1–128 字节，非空；保留既有约束，不把本轮 D-1 的 NUL 规则擅自扩大到该字段 |
| 2 | `activation_sequence` | uint64 BE | 必需 | 严格 > 前序最大值；单调性属 COMMIT 语义验证 |
| 3 | `config_version` | uint64 BE | 必需 | ≥ `trust_root.min_base`；版本单调属 COMMIT 语义验证 |
| 4 | `service_config_digest` | raw32 | 必需 | Service 实际配置 |
| 5 | `executor_config_digest` | raw32 | 必需 | Executor 实际配置 |
| 6 | `manifest_digest` | raw32 | 必需 | 配置清单 |
| 7 | `joint_decision` | 完整 `jd_full_bytes` | 必需 | 完整 16 字段 JointDecision 对象，不是摘要；不重编码、不重排、不拆分签名 |
| 8 | `decided_by` | UTF-8 原始字节 | 必需 | 严格 UTF-8、非空、禁止 NUL；不添加任意 128B 上限；不做 Unicode normalization；必须等于 `JD.decider_id` |
| 9 | `key_id` | UTF-8 原始字节 | 必需 | 严格 UTF-8、非空、禁止 NUL；不添加任意 128B 上限；不做 Unicode normalization；必须等于 `JD.actor_key_id`；仅作一致性守卫，不是公钥解析入口 |
| 10 | `not_before` | int64 BE | 必需 | Unix 秒；`not_before < expiry` |
| 11 | `expiry` | int64 BE | 必需 | Unix 秒；`not_before < expiry` |
| 12 | `revocation_epoch` | uint64 BE | 必需（canonical 物理） | 业务语义可选、缺省 0；但 tag 12 始终显式编码 8 字节，缺省写 uint64 BE 0；物理缺失必须拒绝 |
| 13 | `durability_level` | uint8 enum | 必需 | 0–4 = D-P0..D-P4 |
| — | `external_witness_id` / `witness_counter` / `witness_receipt` | 禁止 | 禁止 | 属 WITNESS_ACK，不在此帧 |
| — | `served_state` / `first_side_effect_guard` / `serving_state` | 禁止 | 禁止 | 动态状态，不得进 COMMIT（§7） |
| — | 未知 tag / 重复 tag / 缺失 tag / 乱序 tag / 尾随字节 | 禁止 | 禁止 | 出现即 fail closed；tag 1–13 各出现一次且严格递增 |

外层 TLV 固定为 `tag(uint8) || length(uint32 BE) || value`，length 只计 value 字节数。payload 最大长度 `1,048,383B`；tag 7 的完整 JD 最大 `1,218B`。`joint_decision_digest` 是从完整 JD 重算的**逻辑比较值**，不再作为独立物理字段，不分配独立 tag。激活确认公钥只通过 `actor_key_id → actor_keys` 精确解析；`key_id` 不得用于取公钥。

`config_content_identity(c) = (service_config_digest, executor_config_digest, manifest_digest)`。

#### 4.1.2 type 2 = WITNESS_ACK（外部见证确认）

| 字段 | 类别 | 类型/编码 | 约束 | 绑定对象 | 签名边界 |
|---|---|---|---|---|---|
| `external_witness_id` | 必需（逻辑） | string | 与内层 Receipt 字段 3 精确相等 | 见证服务身份 | Writer 外层帧签名覆盖；内层 Witness 签名覆盖字段 3 |
| `witness_counter` | 必需（逻辑） | uint64 BE | 与内层 Receipt 字段 8 精确相等；外层只是镜像，不作单调性判断依据 | 单调计数镜像 | Writer 外层帧签名覆盖；内层 Witness 签名覆盖字段 8 |
| `witness_receipt` | 必需 | bytes | 完整 WitnessReceipt v2 原文字节（12 字段，11 unsigned + 1 signature） | Witness 内层签名对象 | Witness 私钥签名；Writer 不得改写任何字段 |
| `confirmed_record_digest` | 必需 | raw32 | 必须与内层 Receipt 字段 9 raw32 精确相等，并命中前序 `ValidatedCommitAnchor.record_digest` | 被确认 COMMIT 的镜像 | 外层字段，不进入 Witness Receipt 签名消息 |
| `activation_id` / `activation_sequence` / `config_version` / 配置摘要 | **禁止** | — | WITNESS_ACK 不携带配置字段；不得读取未定义字段 | — | — |
| 未知字段 | 禁止 | — | 出现即 fail closed | — | — |

**签名边界**：外层 WITNESS_ACK payload 字段由 Writer 外层帧签名覆盖；内层 `witness_receipt` 由 Witness 私钥签名。Writer 签名不替代 Witness 内层签名，反之亦然。`confirmed_record_digest` 是外层镜像，不进入 Witness Receipt 的签名消息。

**分级状态（D-2 同步 + D2-AUTH-001）**：外层布局（`u16BE envelope_version` / `u32BE receipt_v2_length` / Receipt v2 / tag 20–22 mirror）与独立 `DOMAIN_PAYLOAD`（`IAM2-WITNESS-ACK-PAYLOAD-v1\0`，28B）已由 **D2-AUTH-001**（`v1`，`2026-12-07`）**正式批准**，允许 envelope 版本集合 `{1}`，未知版本 fail closed。本轮禁止提前实现 type 2 外层物理编码；decoder 为 `NOT IMPLEMENTED`。

#### 4.1.3 type 3 = SERVING_ADMITTED（服务准入事件）

| 字段 | 类别 | 类型/编码 | 长度/约束 | 绑定对象 | 签名主体 |
|---|---|---|---|---|---|
| `activation_id` | 必需 | opaque string | 必须等于被引用 COMMIT | 激活实例 | 激活主体 `actor_key` |
| `activation_sequence` | 必需 | uint64 BE | 等于被引用 COMMIT | 激活顺序 | 同上 |
| `config_version` | 必需 | uint64 BE | 等于被引用 COMMIT | 配置版本 | 同上 |
| `commit_record_digest` | 必需 | raw SHA-256 | 等于被引用 COMMIT 的帧 `record_digest` | 引用锚 | 同上 |
| `joint_decision_digest` | 必需 | raw SHA-256 | 等于被引用 COMMIT | 共同决定 | 决定者签 + 激活主体转签 |
| `event_reason` | 可选 | enum string | ∈ {`INITIAL_ADMISSION`,`RE_ADMISSION_AFTER_RECOVERY`} | 准入原因 | 激活主体 |
| `service_config_digest` / `executor_config_digest` / `manifest_digest` | 禁止 | — | 通过 `commit_record_digest` 引用，不重复存（避免内容分叉） | — | — |
| `served_state` / `first_side_effect_guard` | 禁止 | — | 派生状态，不进事件（§7） | — | — |
| 未知字段 | 禁止 | — | 出现即 `UNKNOWN_FIELD` | — | — |

### 4.2 `recover_config()` 类型分派伪代码（完整，补全每类验证）

```python
def recover_config(trust_root, journal_bytes, *, end_offset, generation_check):
    # ---- 阶段 0：前置条件（与帧类型无关）----
    if not trust_root_ok(trust_root):                    return RR("TRUST_ROOT")
    if not generation_check(end_offset):                 return RR("SNAPSHOT_CONSISTENCY")

    # ---- 阶段 1：严格切帧（§5），只看 end_offset 之前 ----
    frames = parse_frames_v2(journal_bytes[:end_offset])  # 按 record_length 切，非换行
    parsed, tail_partial = [], False
    for fr in frames:
        cls = classify_frame(fr)                          # §5.5：公共帧结构/长度/摘要/签名/链
        if cls == "TAIL_PARTIAL":
            tail_partial = True; break
        if cls != "COMPLETE":
            return RR(cls)                                # 中间损坏/异常不跳过
        parsed.append(fr)
    if tail_partial and any_nonpadding_after(frames[-1]):
        return RR("BYTES_AFTER_TAIL_PARTIAL")

    # ---- 阶段 2：输入全序去重（与类型无关，字段来自公共帧头）----
    by_digest, seen_seq = {}, {}
    for fr in parsed:
        d = fr.record_digest
        if d in by_digest:
            if by_digest[d].canonical_frame != fr.canonical_frame:
                return RR("DUPLICATE_CONTENT_MISMATCH")
            continue
        by_digest[d] = fr
        s = fr.sequence                                   # 公共帧头 uint64
        if s in seen_seq and seen_seq[s].record_digest != d:
            return RR("FORK_AT_SEQUENCE")
        seen_seq[s] = fr
    ordered = sorted(by_digest.values(), key=lambda f: f.sequence)

    # ---- 阶段 3：前序链 + 全局 sequence 连续（公共，先于类型分派）----
    valid, expected_seq, prev = [], 1, GENESIS_DIGEST(trust_root)
    for fr in ordered:
        if fr.sequence != expected_seq:                  return RR("SEQ_GAP_OR_REORDER")
        if fr.previous_record_digest != prev:            return RR("PREV_DIGEST_MISMATCH")
        valid.append(fr)
        expected_seq += 1; prev = fr.record_digest

    # ---- Stage A：公共帧验证（与帧类型无关）----
    if not writer_frame_signatures_valid(valid, trust_root):
        return RR("WRITER_FRAME_SIGNATURE_INVALID")
    candidate_commits = scan_commit_candidates(valid)       # COMMIT_CANDIDATE_SCAN；仅做候选清点

    # ---- Stage B：COMMIT 单体验证（逐帧、无跨帧依赖）----
    # 每帧产生一个 CommitValidationOutcome 并按源帧 sequence 附着：
    #   VALID   -> 持有不可变 CommitValidationFact；
    #   INVALID -> 持有确定错误码与源帧 sequence；
    #   UNKNOWN -> 仅用于证据不足、外部验证状态无法确定。
    # 单帧 INVALID / UNKNOWN 只终结该帧的验证，不抛出全局异常，也不丢弃此前事实。
    commit_outcomes = []
    for fr in valid:
        if fr.record_type == 1:
            commit_outcomes.append(validate_commit_frame(fr, trust_root, deployment_ctx))  # §4.3.1
        elif fr.record_type not in (2, 3):
            return RR("UNKNOWN_TYPE")   # 未知帧类型属公共结构错误，不是 COMMIT 单帧错误
    commit_facts = [o.fact for o in commit_outcomes if o.status == "VALID"]
    commit_frames = [f.frame for f in commit_facts]

    # ---- Stage C：Ordered COMMIT Prefix Validation（必须先于任何索引建立）----
    # 按 COMMIT 在日志中的顺序逐位置计算前缀全局状态，而不是只输出一个全日志布尔值。
    # 仅检查 COMMIT 之间的单调性、同版本内容冲突、activation_id 唯一性等全局不变量；
    # 当前 activation revocation / 当前配置有效性不在本阶段裁决，留给 Stage F。
    prefix_facts = validate_commit_prefixes(commit_outcomes, trust_root)  # §4.3.4 / §18.4

    # ---- Stage D：构建 Prefix-Aware ValidatedCommitIndex ----
    # 索引同时保存每个 COMMIT 的单帧 outcome、sequence、前缀状态、前缀错误来源与候选资格；
    # INVALID / UNKNOWN 条目必须保留为事实，但不得进入合格锚点候选集合。
    validated_index = build_prefix_aware_commit_index(prefix_facts, commit_outcomes)

    # ---- Stage E：依赖记录验证，使用前序唯一锚点 ----
    for fr in valid:
        if fr.record_type not in (2, 3):
            continue
        # selector 只输入索引与依赖记录 sequence；不得读取 Receipt 字段 9/10、
        # 未验签 activation 三元组或 witness identity，也不得按字段匹配反向挑选 COMMIT。
        selection = select_validated_commit_anchor(validated_index, fr.sequence)

        # 1. 索引内部不变量损坏（优先级最高）；不得误报为普通 AMBIGUOUS。
        if selection.invariant_violation:
            return RR("INTERNAL_INDEX_INVARIANT_VIOLATION")

        # 2. 历史前缀确定性失效：不得回退到更早 VALID COMMIT，也不得混为 MISSING/AMBIGUOUS。
        if selection.prefix_status == "PREFIX_INVALID":
            return RR("COMMIT_PREFIX_INVALID", source=selection.prefix_error_sources)

        # 3. 历史前缀无法建立：独立 fail closed，不得冒充确定 INVALID。
        if selection.prefix_status == "PREFIX_UNKNOWN":
            return RR(selection.unknown_code, source=selection.prefix_error_sources)

        # 4-6. 合法索引下的普通选择失败分类。
        if selection.status == "MISSING":                return RR("COMMIT_ANCHOR_MISSING")
        if selection.status == "FUTURE":                 return RR("COMMIT_ANCHOR_FUTURE")
        if selection.status == "AMBIGUOUS":              return RR("COMMIT_ANCHOR_AMBIGUOUS")

        # 7. 只有以上全部通过后才能使用锚点；不再从候选集合回退挑选。
        anchor = selection.anchor
        if anchor is None:                               return RR("COMMIT_ANCHOR_MISSING")
        if anchor.sequence >= fr.sequence:               return RR("COMMIT_ANCHOR_FUTURE")
        if fr.record_type == 2:
            validate_witness_ack_frame(fr, trust_root, anchor)      # §4.3.2
            witnesses.append(fr)
        else:
            validate_serving_admitted_frame(fr, trust_root, anchor) # §4.3.3
            admissions.append(fr)

    # ---- 阶段 5：尾部残缺一律保守 ----
    if tail_partial:
        return RR("TAIL_PARTIAL_PRESENT")                 # §4.5 理由

    # ---- 当前候选 COMMIT（仅供 Stage F 使用，不是最终 COMMIT_PRECHECK）----
    # 选择规则见 §18.2/§18.4：按完整已验证前缀内的 activation_sequence/config_version 语义确定，
    # 不读取 D 之后的撤销/新 activation 去改写历史锚点。当前撤销判定留给 Stage F。
    current = select_current_commit_candidate(validated_index, full_prefix=valid)  # §18.2

    # ---- Stage F：完整日志 / 当前状态最终判定（不在本函数提前输出枚举）----
    # 历史前缀 ACCEPT 不等于完整日志 ACCEPT；后续冲突 COMMIT 只影响冲突位置及之后的前缀。
    # 完整日志中只要存在适用的 INVALID COMMIT 单帧结果，就必须 REJECT；
    # 不得因为某个 WITNESS_ACK 在其历史前缀上成功而接受包含后续无效 COMMIT 的日志。
    complete_log = validate_complete_log_commit_globals(
        prefix_facts, commit_outcomes, trust_root)  # §18.4
    if complete_log.failed:
        return RR(complete_log.code)

    # 最终 COMMIT_PRECHECK 由 R3.2.10-R1 在阶段一全部适用检查完成后产生；
    # ValidatedCommitIndex / ValidatedCommitAnchor 不得冒充该最终枚举。
    serving = derive_serving_state(valid, commit_frames,
                                   current.activation_id if current is not None else None)  # §7.2 / §18.2
    return RecoveryResult(READY=True, current_candidate=current, valid_prefix=valid,
                          serving_state=serving, state="CONFIG_COMMITTED",
                          commit_index=validated_index,
                          complete_log_status=complete_log.status)  # 内部结果，非最终 COMMIT_PRECHECK
```

**关键修正点**：
- Stage A 只用公共帧头字段（sequence/previous_record_digest/record_digest）做结构、链与 Writer 签名验证，不读取 `activation_id`/`config_version` 等类型专属字段。
- Stage B 的 `validate_commit_frame` 只做单帧可独立完成的验证，输出 `CommitValidationOutcome`：`VALID` 持有不可变 `CommitValidationFact`，`INVALID` 持有确定错误码及源帧 sequence，`UNKNOWN` 仅限证据不足 / 外部验证状态无法确定；确定签名错误不得伪装为 `UNKNOWN`。它不得读取、比较任何 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT 帧，也不得做跨帧单调性或冲突检查；单帧失败不终止恢复流程。
- Stage C 消费按 sequence 排序的全部 `CommitValidationOutcome`，在任何索引建立之前按 COMMIT 日志顺序逐位置输出可查询的 `CommitPrefixFact` 与 `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 前缀状态及错误来源；它不输出单一全日志布尔值。INVALID COMMIT 从其所在位置起使前缀不可用，后续 VALID COMMIT 不得清除该错误；当前 activation revocation 与当前配置有效性不属于本阶段，留在 Stage F。
- Stage D 在 Stage A–C 全部适用检查完成后构建 `Prefix-Aware ValidatedCommitIndex`；索引同时保存单帧 outcome、sequence、前缀状态、前缀错误来源与候选资格。只有单帧 `VALID`、所在位置 `PREFIX_VALID` 且满足 activation/config 选择规则的 COMMIT 才可进入合格候选集合；`INVALID` / `UNKNOWN` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 条目必须保留为事实但不得进入候选集合；不得静默删除无效 COMMIT 后把剩余序列当作连续有效历史。
- Stage E 对每条依赖记录，取该帧 sequence **之前**前缀中按 §18.2/§18.4 规则唯一确定的 `ValidatedCommitAnchor`；不得使用 raw candidate、未通过前缀检查的 COMMIT、未来 COMMIT 或歧义 COMMIT。`select_validated_commit_anchor` 只输入前缀索引与依赖记录 sequence，不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity；它先检查索引内部不变量，破坏时返回 `INTERNAL_INDEX_INVARIANT_VIOLATION`，再按 §18.3.3 冻结优先级传播 `PREFIX_INVALID` / `PREFIX_UNKNOWN`（分别 `COMMIT_PREFIX_INVALID` / `unknown_code`），只有索引合法、前缀 `PREFIX_VALID` 且应用全部规则后仍无法唯一确定时才允许 `COMMIT_ANCHOR_AMBIGUOUS`。`PREFIX_INVALID` 绝不回退到更早 VALID COMMIT。多个前序 COMMIT 本身不是歧义。
- `ValidatedCommitAnchor` 是逐帧验证的内部中间事实，**不是** R3.2.10 的最终 `COMMIT_PRECHECK`，也不得对外冒充 `VALID_COMMIT_PRESENT`。
- Stage C 的内容等价仅在 `commit_frames` 上做，type 2/3 不参与。
- 阶段 6 返回值明确为 `CONFIG_COMMITTED`，**不是** `EXECUTION_READY`（阻断 3）。
- 最终全局 `COMMIT_PRECHECK` 由 R3.2.10-R1 在阶段一全部适用检查完成后产生；本函数不提前输出最终枚举。

### 4.3 逐类验证函数定义

#### 4.3.1 `validate_commit_frame(fr, trust_root, deployment_ctx)` → `CommitValidationOutcome`

输入：单帧 COMMIT `fr`（已通过 Stage A 公共结构/链/Writer 签名验证）、`trust_root`、当前验证时刻与该单帧验证所需的部署上下文 `deployment_ctx`。

输出：`CommitValidationOutcome`，至少含 `status`、`source_sequence`、`fact` / `code`。`VALID` 持有不可变 `CommitValidationFact`（至少包含 `record_digest`、`activation_id`、`activation_sequence`、`config_version`、`config_content_identity`、完整 JD 解析结果（不可变规范表示）、重算得到的 `joint_decision_digest`、源帧引用 `frame`）；`INVALID` 持有确定错误码 `code` 与源帧 sequence；`UNKNOWN` 仅用于证据不足、外部验证状态无法确定且无法确定单帧真伪的场合。任一确定性检查失败返回 `INVALID`，**不抛全局异常**；确定签名错误不得伪装为 `UNKNOWN`。Stage B 保留全部 outcome 供 Stage C/D/F 使用。

本函数只做**单帧可独立完成**的验证，不读取、比较任何其他日志帧（WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT）。检查顺序：

1. 严格解析 tag 1–13 的 TLV 结构：顺序递增、各一次、无未知/重复/缺失 tag、无尾随字节；tag 12 必须物理存在；payload ≤ 1,048,383B，tag 7 value ≤ 1,218B。
2. 禁止字段（`served_state`/`first_side_effect_guard`/`serving_state`/见证字段）任一出现 → `FORBIDDEN_COMMIT_FIELD`。
3. 每个字段类型/长度/编码符合 §4.1.1；`activation_id` 用 `==` 比较（opaque string，禁止 `<`/`<=`）；`decided_by`/`key_id` 严格 UTF-8、非空、禁 NUL，不加 128B 上限、不归一化。
4. 严格解析 tag 7 的完整 16 字段 JointDecision；解析失败或字段数/顺序不符 → `JOINT_DECISION_SCHEMA_INVALID`。
5. 通过 `decider_key_id → decider_keys` 确定决定者公钥（用途 `decision`、未撤销、有效期内），验证 `decision_signature`；失败 → `JOINT_DECISION_SIGNATURE_INVALID`。
6. 通过 `actor_key_id → actor_keys` 确定激活主体公钥（用途 `activation_confirmation`、未撤销、有效期内），验证 `activation_confirmation_signature`；失败 → `ACTIVATION_CONFIRMATION_INVALID`。
7. 检查 COMMIT `key_id == JD.actor_key_id`、`decided_by == JD.decider_id`；不等 → `DECISION_ACTOR_BINDING_MISMATCH` / `DECIDER_BINDING_MISMATCH`。`key_id` 只作守卫，不用于取公钥。
8. 重算 `joint_decision_digest = SHA256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)`，作为本帧派生事实写入 `CommitValidationFact`。本步**不与** Witness Receipt 字段 10、SERVING_ADMITTED 或任何其他帧比较；digest 不传给验签函数。
9. 单帧约束：`config_version ≥ trust_root.min_base`、`not_before < expiry`、`durability_level ∈ {0,1,2,3,4}`，以及单帧适用的 deployment / Trust Root / 密钥用途 / 有效期 / 撤销检查；任一失败即对应 fail closed。
10. 返回 `CommitValidationOutcome(status=VALID, fact=CommitValidationFact(...))`；失败按确定错误码返回 `INVALID` 或（仅限证据不足）`UNKNOWN`，均携带 `source_sequence`，不向上抛全局异常。本函数**不**检查 `activation_sequence`/`config_version` 跨帧单调性、不检查同版本内容冲突、不检查 `activation_id` 跨帧唯一性——这些属 Stage C 的 COMMIT 专属全局检查（§4.3.4）。本函数不得输出最终 `VALID_COMMIT_PRESENT`。

> **跨帧绑定边界**：Receipt 字段 10、SERVING_ADMITTED 的 `joint_decision_digest`、WITNESS_ACK 外层镜像等比较，一律不在本函数执行，统一由 Stage E 的 `validate_witness_ack_frame` / `validate_serving_admitted_frame` 使用 `ValidatedCommitAnchor` 完成。

#### 4.3.2 `validate_witness_ack_frame(fr, trust_root, anchor)`

`anchor` 必须是 Stage D `ValidatedCommitIndex` 中、位于该 WITNESS_ACK sequence **之前**的最新且唯一 `ValidatedCommitAnchor`（由 Stage E 选择），不是 raw candidate，也不是最终全局 `COMMIT_PRECHECK`。

1. 必需逻辑字段存在；外层物理编码已由 `D2-AUTH-001` 正式批准；本函数不猜测未定义的 TLV tag/顺序/长度前缀；decoder 未实现时，payload_digest 层状态为 `NOT IMPLEMENTED`，不得宣称完整验证链闭合。
2. 禁止字段（`activation_id`/`activation_sequence`/`config_version`/配置摘要）出现 → `FORBIDDEN_CONFIG_FIELD_IN_WITNESS`。
3. 按 R3.2.6 §6.6 的九步无状态顺序执行：帧结构 → Writer 验签 → Receipt 解析 → Trust Root/key 状态与唯一公钥 → Witness 内层验签 → 前序 `ValidatedCommitAnchor` 绑定 → 三个外层镜像比较。
4. `anchor` 只能是当前 ACK 前序前缀内最新且唯一、已完成 COMMIT 专属验证的 `ValidatedCommitAnchor`；selector 按 §18.3.3 冻结优先级返回结果：索引不变量破坏 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；`prefix_status = PREFIX_INVALID` → `COMMIT_PREFIX_INVALID`（携带源错误，不得回退更早 VALID COMMIT）；`PREFIX_UNKNOWN` → `unknown_code`；缺失/未验证/歧义/未来引用分别 fail closed（歧义仅限索引合法、前缀 PREFIX_VALID 且规则穷尽）。
5. 内层字段 9 必须与 `anchor.record_digest` raw32 精确相等；字段 10 `joint_decision_digest` 与 activation 三元组按既有绑定检查。
6. 外层 `confirmed_record_digest` 必须与内层字段 9 精确相等；外层 `external_witness_id`/`witness_counter` 必须分别与内层字段 3/8 精确相等。
7. 内层 `witness_counter` 用于状态裁决；外层 counter 只作镜像，不推进单调状态。状态写入只在阶段一全部适用检查完成后进行。
8. WITNESS_ACK 不推进配置版本、不参与 `config_content_identity`、不构成 Commit Point（§6.1）。
9. 见证缺失不使 COMMIT 失效，仅降低 D-P3 检测能力（D-P4 `DEPLOY-UNKNOWN`）。

#### 4.3.3 `validate_serving_admitted_frame(fr, trust_root, anchor)`

`anchor` 必须是 Stage D `ValidatedCommitIndex` 中、位于该 SERVING_ADMITTED sequence **之前**的最新且唯一 `ValidatedCommitAnchor`。

1. 必需字段存在；缺失 → `MISSING_ADMISSION_FIELD`。
2. 禁止字段（双端配置摘要、`served_state`/`first_side_effect_guard`）出现 → `FORBIDDEN_ADMISSION_FIELD`。
3. `anchor` 由与 WITNESS_ACK 相同的 selector（§18.3.3 冻结优先级）在 D 的前缀上选择；selector 检出索引内部不变量破坏（含两个同等最新且均标合格、INVALID/PREFIX_INVALID 条目被标为可选锚点、entry 与 `CommitPrefixFact` 不一致、声称通过 Stage C 但缺前缀事实）→ `INTERNAL_INDEX_INVARIANT_VIOLATION`；`prefix_status = PREFIX_INVALID` → `COMMIT_PREFIX_INVALID`（携带源错误，不得回退更早 VALID COMMIT）；`PREFIX_UNKNOWN` → `unknown_code`；零锚点 → `COMMIT_ANCHOR_MISSING`；索引合法、前缀 PREFIX_VALID 且应用全部选择规则后仍无法唯一确定 → `COMMIT_ANCHOR_AMBIGUOUS`。`commit_record_digest` 必须等于 `anchor.record_digest`，不相等 → `ADMISSION_DANGLING_COMMIT`。**多锚点本身不得直接判为普通 `AMBIGUOUS`；两条依赖路径必须 `same prefix facts => same selector result => same prefix failure classification`。**
4. 帧 `sequence > anchor.sequence`；否则 `ADMISSION_BEFORE_COMMIT`（禁止事件先于 COMMIT）。
5. `activation_id`/`activation_sequence`/`config_version`/`joint_decision_digest` 逐项 `==` `anchor` 对应字段；任一不等 → `ADMISSION_BINDING_MISMATCH`（分具体 code：`ACTIVATION_MISMATCH`/`ACTIVATION_SEQ_MISMATCH`/`VERSION_MISMATCH`/`JOINT_DECISION_MISMATCH`）。
6. 事件签名主体 = 该 COMMIT 的激活主体（同 `actor_key`/`key_id`）；否则 `ADMISSION_SIGNER_MISMATCH`；验签失败 → `ADMISSION_SIGNATURE_INVALID`。
7. `event_reason` 若出现 ∈ 允许枚举；否则 `BAD_EVENT_REASON`。
8. SERVING_ADMITTED 不推进配置版本、不构成 Commit Point。

#### 4.3.4 `validate_commit_prefixes(outcomes, trust_root)`（Stage C）

输入：Stage B 产生的全部 `CommitValidationOutcome`（按 COMMIT 源帧 sequence 有序，含 `VALID` / `INVALID` / `UNKNOWN`）、`trust_root`。输出：有序 `CommitPrefixFact` 序列；每个位置对应截至该 COMMIT 的前缀全局状态。本函数**必须**在 Stage D 建立 `Prefix-Aware ValidatedCommitIndex` 之前完成；单帧验证事实不可被后续事件覆盖，后续失败或冲突只影响其发生位置及之后的前缀状态。本函数只处理 COMMIT outcome 之间的约束，不读取 WITNESS_ACK / SERVING_ADMITTED，也不得提前输出最终 `COMMIT_PRECHECK`。

`CommitPrefixFact` 至少包含：`commit_sequence`、`commit_validation_outcome`（原 `commit_validation_fact` 作为其 `VALID` 成员保留）、`prefix_global_status`、`prefix_error_source`、`activation_sequence_state`、`config_version_state`、`activation_id_state`、`applicable_conflicts`。字段名可调整，但必须可按 COMMIT 所在位置独立查询前缀状态。

`prefix_global_status ∈ {PREFIX_VALID, PREFIX_INVALID, PREFIX_UNKNOWN}`；前缀状态**单调不改善**：`PREFIX_VALID → PREFIX_UNKNOWN → PREFIX_INVALID`，一旦进入 `PREFIX_INVALID` 或 `PREFIX_UNKNOWN`，后续 `VALID` COMMIT 不得自动清除。`prefix_error_source` 是 `{commit_sequence, error_code, error_class}` 的有序集合，保留原始错误类别与源 sequence。

1. 单帧 `INVALID`：该位置及之后的前缀状态置 `PREFIX_INVALID`，错误来源记入该 COMMIT 的 `sequence` 与原始错误码。不得把确定错误（例如 `JOINT_DECISION_SIGNATURE_INVALID`）改记为 `UNKNOWN`。
2. 单帧 `UNKNOWN`：该位置及之后的前缀状态置 `PREFIX_UNKNOWN`（若已 `PREFIX_INVALID` 则保持 `PREFIX_INVALID`），错误来源记入源 sequence 与 `UNKNOWN` 原因；按既有 fail-closed 规则拒绝确定性接受。
3. 前缀状态只依赖该位置及之前的 COMMIT outcome；后续 INVALID COMMIT 不得反向污染更早前缀；不得以跳过 INVALID COMMIT 的方式重新拼接出连续有效历史，也不得把无效 COMMIT 从日志中静默删除。
4. `activation_sequence` 严格递增（>`前序最大值`）；回退或重复 → 该位置及之后的前缀状态置 `PREFIX_INVALID`，记录 `ACTIVATION_SEQ_NOT_MONOTONIC`。
5. `config_version` 单调不减（`≥ 前序最大值`）；回退 → 该位置及之后 `PREFIX_INVALID`，记录 `VERSION_REGRESSION`。
6. 相同 `config_version` 的 `config_content_identity` 必须一致；不一致 → 该位置及之后 `PREFIX_INVALID`，记录 `FORK_SAME_VERSION`。
7. 同一 `activation_id` 不得绑定两个不同 `record_digest` 的 COMMIT；冲突 → 该位置及之后 `PREFIX_INVALID`，记录 `ACTIVATION_ID_CONFLICT`。
8. 已失效前缀中的后续 COMMIT 不得被当作正常有效锚点；失败发生之前已经成立的历史前缀事实保持不变。
9. COMMIT 之间的其他全局结构不变量按原规范适用口径检查；单帧有效期、deployment、Trust Root 与密钥授权已在 Stage B 的适用验证时刻完成，不在本阶段重复裁决。当前 activation revocation / 当前配置失效属于 Stage F，不在此阶段输出 `CURRENT_REVOKED`。
10. 完整日志最终检查由 Stage F 执行（`validate_complete_log_commit_globals`），它必须消费全部 outcome；不得为了保留早期前缀而忽略完整日志最终检查。

> Stage C 的输入是 Stage B 的全部 outcome（含失败事实），不是 raw candidate；`COMMIT_CANDIDATE_SCAN` 永不进入本函数，也不构成任何锚点来源。

### 4.4 类型验证故障矩阵

| # | 场景 | 预期结果 | 失败原因（code） |
|---|---|---|---|
| 1 | 正常 COMMIT（全字段合法、签名有效、链连续） | 通过；进入 `commit_facts` | — |
| 2 | COMMIT 缺 `activation_id` | `RECOVERY_REQUIRED` | `MISSING_COMMIT_FIELD` |
| 3 | COMMIT `activation_sequence` 为 string 而非 uint64 | `RECOVERY_REQUIRED` | `BAD_FIELD_TYPE`（类型检查在 §4.3.1 步 3） |
| 4 | WITNESS_ACK 携带 `config_version` | `RECOVERY_REQUIRED` | `FORBIDDEN_CONFIG_FIELD_IN_WITNESS` |
| 5 | WITNESS_ACK 缺 `witness_counter` | `RECOVERY_REQUIRED` | `MISSING_WITNESS_FIELD` |
| 6 | WITNESS_ACK 引用不存在的 COMMIT digest | `RECOVERY_REQUIRED` | `COMMIT_ANCHOR_MISSING` |
| 7 | SERVING_ADMITTED 引用不存在的 COMMIT | `RECOVERY_REQUIRED` | `ADMISSION_DANGLING_COMMIT` |
| 8 | SERVING_ADMITTED 的 `activation_id`/`activation_sequence` 与 COMMIT 不符 | `RECOVERY_REQUIRED` | `ACTIVATION_MISMATCH`/`ACTIVATION_SEQ_MISMATCH` |
| 9 | SERVING_ADMITTED 的 `config_version` 与 COMMIT 不符 | `RECOVERY_REQUIRED` | `VERSION_MISMATCH` |
| 10 | 未知帧类型（type=4） | `RECOVERY_REQUIRED` | `UNKNOWN_TYPE` |
| 11 | 未知字段（payload 含未定义 key） | `RECOVERY_REQUIRED` | `UNKNOWN_FIELD`（公共检查）/ `FORBIDDEN_*_FIELD`（类型专属） |
| 12 | 类型正确但签名错误（任一帧） | `RECOVERY_REQUIRED` | `SIGNATURE_INVALID`/`WITNESS_SIGNATURE_INVALID`/`ADMISSION_SIGNATURE_INVALID` |
| 13 | SERVING_ADMITTED sequence ≤ COMMIT sequence | `RECOVERY_REQUIRED` | `ADMISSION_BEFORE_COMMIT` |
| 14 | WITNESS_ACK counter 回退 | `RECOVERY_REQUIRED` | `WITNESS_COUNTER_REGRESSION` |
| 15 | SERVING_ADMITTED 签名者 ≠ COMMIT 激活主体 | `RECOVERY_REQUIRED` | `ADMISSION_SIGNER_MISMATCH` |
| 16 | Witness Receipt 版本 ≠ 2 | `RECOVERY_REQUIRED` | `WITNESS_RECEIPT_VERSION_INVALID` |
| 17 | Witness Trust Root 查询不唯一或未知 | `RECOVERY_REQUIRED` | `WITNESS_TRUST_ROOT_AMBIGUOUS` / `WITNESS_TRUST_ROOT_UNKNOWN` |
| 18 | Witness key 用途不匹配 / 过期 / 撤销 / 状态未知 | `RECOVERY_REQUIRED` | `WITNESS_KEY_UNAUTHORIZED` |
| 19 | Witness 内层签名无效 | `RECOVERY_REQUIRED` | `WITNESS_SIGNATURE_INVALID` |
| 20 | Receipt 字段 9 ≠ COMMIT `record_digest` | `RECOVERY_REQUIRED` | `WITNESS_COMMIT_BINDING_MISMATCH` |
| 21 | Receipt 字段 10 JD digest 或 activation 绑定不一致 | `RECOVERY_REQUIRED` | `WITNESS_JD_BINDING_MISMATCH` |
| 22 | 外层 `confirmed_record_digest` ≠ 内层字段 9 | `RECOVERY_REQUIRED` | `WITNESS_CONFIRMED_DIGEST_MISMATCH` |
| 23 | 外层 `external_witness_id` ≠ 内层字段 3 | `RECOVERY_REQUIRED` | `WITNESS_IDENTITY_MISMATCH` |
| 24 | 外层 `witness_counter` ≠ 内层字段 8 | `RECOVERY_REQUIRED` | `WITNESS_COUNTER_MISMATCH` |
| 25 | COMMIT 锚点缺失 / 未验证 / 歧义 / 未来引用 | `RECOVERY_REQUIRED` | `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_UNVALIDATED` / `COMMIT_ANCHOR_AMBIGUOUS`（仅限索引合法且规则穷尽）/ `COMMIT_ANCHOR_FUTURE` |
| 26 | counter conflict / replay / regression | `RECOVERY_REQUIRED` | `WITNESS_COUNTER_CONFLICT` / `WITNESS_COUNTER_REPLAY` / `WITNESS_COUNTER_REGRESSION` |
| 27 | COMMIT 全局单调性 / 同版本内容冲突 / `activation_id` 冲突（Stage C） | `RECOVERY_REQUIRED` | `ACTIVATION_SEQ_NOT_MONOTONIC` / `VERSION_REGRESSION` / `FORK_SAME_VERSION` / `ACTIVATION_ID_CONFLICT` |
| 28 | COMMIT 单帧 `INVALID`（后续 COMMIT 失败不影响更早前缀） | 该 COMMIT 及之后前缀 `PREFIX_INVALID`，更早历史前缀保持；完整日志 `RECOVERY_REQUIRED` | 源 COMMIT 原始错误码，如 `JOINT_DECISION_SIGNATURE_INVALID` |
| 29 | COMMIT 单帧 `UNKNOWN`（证据不足 / 外部状态无法确定） | 该 COMMIT 及之后前缀 `PREFIX_UNKNOWN`；完整日志 `RECOVERY_REQUIRED` | 对应 `CONFIG_LAYER_UNKNOWN` / 状态未知原因 |
| 30 | `INVALID` COMMIT 被错误写入合格锚点集合 | `RECOVERY_REQUIRED` | `INTERNAL_INDEX_INVARIANT_VIOLATION` |
| 31 | `PREFIX_INVALID` COMMIT 被错误标记为可选锚点 | `RECOVERY_REQUIRED` | `INTERNAL_INDEX_INVARIANT_VIOLATION` |
| 32 | 索引 entry 与 `CommitPrefixFact` 不一致 / 声称通过 Stage C 但缺前缀事实 / 一个 prefix 内两个同等最新且均标合格 | `RECOVERY_REQUIRED` | `INTERNAL_INDEX_INVARIANT_VIOLATION` |
| 33 | 合法索引下应用全部规则后仍无法唯一确定锚点 | `RECOVERY_REQUIRED` | `COMMIT_ANCHOR_AMBIGUOUS`（仅限索引不变量全部通过后） |
| 34 | 完整日志含适用 INVALID COMMIT，但某 WITNESS_ACK 历史前缀 ACCEPT | 历史结果保留 ACCEPT；完整日志 `RECOVERY_REQUIRED` | 源 COMMIT 单帧错误码（Stage F 完整日志拒绝） |
| 35 | 依赖记录 D 的前缀确定性失效（selector 返回 `prefix_status = PREFIX_INVALID`） | `RECOVERY_REQUIRED`，Stage E fail closed，不得回退更早 VALID COMMIT | `COMMIT_PREFIX_INVALID`（携带 `prefix_error_sources`：源 COMMIT sequence、原始错误码与错误类别；不得混为 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_AMBIGUOUS` 或普通签名错误） |

> `COMMIT_PREFIX_INVALID` 是本轮为闭合 selector → Stage E 传播新增的最小明确错误码（R5.1.8.5）。它只在 `prefix_status = PREFIX_INVALID` 且索引内部不变量通过后使用；索引损坏仍优先返回 `INTERNAL_INDEX_INVARIANT_VIOLATION`（情况 A）。`PREFIX_UNKNOWN` 用 `unknown_code` 对应的既有 UNKNOWN fail-closed 错误（见 #29），不复用本码。

### 4.5 尾部残缺仍一律 `RECOVERY_REQUIRED`（保留 R3.2.3 §4.4）

理由不变：①`side_effect_evidence` 无定义不得用于安全决策；②配置提交有效性属 C7-B，副作用是否发生属 P6，本机不可区分（S14/S17）；③尾部残缺可能正是已完成首次副作用准入的 COMMIT，回退旧版会造成"服务 v2→掉电→回退 v1"。本轮不改变此裁决。

---

## 5. 帧编码关联问题（Writer、域分离、长度上限）

### 5.1 保留的单向计算链（R3.2.3 §3.2）

```
canonical payload bytes
  → payload_digest = H(DOMAIN_PAYLOAD || payload_bytes)
  → record_core    = header_bytes || payload_bytes || payload_digest || commit_marker
  → record_digest  = H(DOMAIN_RECORD || record_core)
  → signature      = Ed25519(signer_key, DOMAIN_SIGNATURE || record_digest)
  → physical_frame = record_core || record_digest || signature
```

当前 `record_digest` 只作为物理帧字段存在，由后续帧 `previous_record_digest` 引用；任何帧不得在自身 payload 内引用自身 `record_digest`（无自引用，§12.2 一致性）。签名是帧尾独立定长字段，不在 payload 内。

### 5.2 Writer 与全局 sequence（修复 R3.2.3 §3.4 的 Writer 矛盾）

**R3.2.3 的矛盾**：§3.4 表中 `WITNESS_ACK` 写入主体写"外部见证服务"，但 §4.1 单写者模型与 §4.3 全局 `sequence` 严格连续假设只有本地配置 Writer 能保证——若见证服务独立 append，则无法保证全局 sequence 无缺口。

**R3.2.4 唯一决定：单一物理 Writer 模型**。

| 要素 | 定义 | 等级 |
|---|---|---|
| 物理追加主体 | **唯一本地配置 Writer**（deployment 内一个逻辑 writer，ADMIN 决定者指定） | `ARCH`；生产装配 `DEPLOY-UNKNOWN` |
| 见证服务角色 | **只生成签名回执**（`witness_receipt` + `witness_counter`），**不直接 append 帧**；回执交给本地 Writer，由 Writer 包装成 `WITNESS_ACK` 帧追加 | `ARCH` |
| 记录签名主体 | COMMIT/SERVING_ADMITTED = 激活主体 `actor_key`；WITNESS_ACK = 见证服务密钥（回执内签名），帧外层由 Writer 封装 | `ARCH` |
| 全局 sequence 分配主体 | 唯一本地 Writer（在 `WRITE` 临界区内 `seq = tail.sequence + 1`） | `ARCH` |
| writer lock 持有者 | 本地 Writer，从选 tail 到 append+flush+读回校验 | `ARCH`；Windows 实现 `UNKNOWN`/`TODO`（S16） |
| append 与扫描互斥 | 扫描固定 `end_offset`，只读之前完整帧；Writer 只追加到 `end_offset` 之后（§9.4/C7-A） | `ARCH`；`SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` |
| 多写者竞争失败策略 | 第二个 writer 取锁失败即 fail closed，不 append | `ARCH` |
| 见证回执丢失 | 不影响 COMMIT 有效性；D-P3 检测能力下降 | `DEPLOY-UNKNOWN` |

**明确禁止**：不得同时声称"外部 Witness 独立写入日志"又默认"本地单 writer 保证全局 sequence"——二者不可兼得。本规范选择单一物理 Writer，见证降级为回执签发者。

### 5.3 域分离常量（精确字节值）

三个域分离前缀用于 `H(...)` 与签名的输入隔离。**精确定义**（`ARCH`，实现时按此固化，属协议常量）：

| 常量 | 字节值（十六进制） | ASCII/说明 | 版本规则 | 用途 |
|---|---|---|---|---|
| `DOMAIN_PAYLOAD` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` | `IAM2-PAYLOAD-v1\0`（16 字节，含结尾 NUL） | 随 payload 编码版本，v1 固定 | `payload_digest = SHA256(DOMAIN_PAYLOAD || payload)` |
| `DOMAIN_RECORD` | `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00` | `IAM2-RECORD-v1\0`（16 字节） | 随 record_core 版本，v1 固定 | `record_digest = SHA256(DOMAIN_RECORD || record_core)` |
| `DOMAIN_SIGNATURE` | `49 41 4D 32 2D 53 49 47 2D 76 31 00` | `IAM2-SIG-v1\0`（13 字节） | 随签名方案版本，v1 固定（Ed25519） | `signature = Ed25519(key, DOMAIN_SIGNATURE || record_digest)` |

**规则**：
- 域前缀为每个摘要/签名输入的**第一段的固定字节**，拼接在输入最前；
- 版本升级（如 v2）必须定义新的域常量字节值，且旧域常量仍可验证旧帧（双版本并存，不覆盖）；
- 三个常量互不相同、无前缀包含关系（`IAM2-PAYLOAD-v1\0`/`IAM2-RECORD-v1\0`/`IAM2-SIG-v1\0` 两两不同），防止跨用途重放；
- 禁止用抽象名称代替字节值——上述字节值是本规范的协议常量，不可"实现时自行选择"。

### 5.3.1 Payload 版本映射（R5.1.8 冻结）

| frame version | frame type | payload schema | decoder | `DOMAIN_PAYLOAD` | 状态 |
|---|---|---|---|---|---|
| `0x0002` | `1` COMMIT | COMMIT payload v1 / T1 / tags 1–13 | v1 T1 payload decoder | `IAM2-PAYLOAD-v1\0`（16B） | 常量/规则 `ARCH` 冻结；**映射决议 `PROPOSED`** |
| `0x0002` | `2` WITNESS_ACK | WITNESS_ACK envelope v1（I1.0 方案 B：`u16BE envelope_version=1`；允许集合 `{1}`） | **未实现**（`NOT IMPLEMENTED`） | `IAM2-WITNESS-ACK-PAYLOAD-v1\0`（28B） | `APPROVED`（`D2-AUTH-001`，`2026-12-07`，四项范围）；decoder `NOT IMPLEMENTED` |
| `0x0002` | `3` SERVING_ADMITTED | 外层 schema 未冻结 | `UNSPECIFIED` | `UNSPECIFIED` | `UNSPECIFIED/BLOCKED` |
| `0x0002` | `4` ACTIVATION_REVOCATION | 未定义 | `UNSPECIFIED` | `UNSPECIFIED` | `OUT_OF_SCOPE`（类型号由 R3.2.9 固定） |
| 其他 | 其他 | — | 拒绝 | — | fail closed |

映射键为 `(frame version, frame type)`；`DOMAIN_PAYLOAD` 是验证器内部摘要域，不是线上第三个版本字段，不进入 payload，也**不得**用 payload 内 `envelope_version` 选择域。映射缺失或未知组合必须 fail closed，不得按 payload 长度、字段形态或内容猜测版本。旧版本验证路径不得被新版本覆盖。

**授权边界（D-2 同步 + D2-AUTH-001）**：`(0x0002,2)` 的独立域方案、28B 常量、Envelope v1 与允许版本集合 `{1}` 已由 **D2-AUTH-001** 正式批准；type 3 / 4 的物理 payload schema 与 domain mapping **仍未被正式授权**。当前实现对全部 frame type 共用 `IAM2-PAYLOAD-v1\0` 属**实现现状**（授权后应由实现层按 `(version,type)` 查表，本阶段不改代码）。COMMIT v1 的 `ARCH` 仅冻结常量与规则，其具体映射决议仍为 `PROPOSED`（未连带批准）。

### 5.3.2 D-2 设计审查状态与授权边界（I1.0 同步）

| 对象 | 状态 |
|---|---|
| D-2 设计审查 | `APPROVED`（D2-R1.1 `812f73b`） |
| **D2-AUTH-001 正式协议授权（四项）** | **`APPROVED`**（`v1`，`2026-12-07`） |
| 域分派键 `(frame_version, frame_type)` | `APPROVED` |
| WITNESS_ACK 独立域常量（28B） | `APPROVED` |
| `(0x0002,2)` 映射正式授权 | `APPROVED` |
| WITNESS_ACK envelope v1 / 允许集合 `{1}` | `APPROVED` |
| COMMIT v1 具体映射决议 | `PROPOSED`（无更高权威正式决议） |
| SERVING_ADMITTED | `BLOCKED` |
| ACTIVATION_REVOCATION | `OUT_OF_SCOPE` |
| WITNESS_ACK decoder | `NOT IMPLEMENTED` |
| Counter 持久化 / 崩溃恢复 | `NOT IMPLEMENTED` / `DEPLOY-UNKNOWN` |
| E2E golden vector | `NOT IMPLEMENTED` |
| Pipeline 最终 VALID | `NOT ESTABLISHED` |
| Web / Backend / Agent / IAM / ZKP 生产链路 | `NOT INTEGRATED` |

**规则**：设计审查批准 **≠** 正式协议授权；本表任何状态不得因文档同步自动升级，升级须有独立决议依据。

### 5.4 `MAX_RECORD_LEN` 归属（协议固定常量）

**唯一决定**：`MAX_RECORD_LEN` 为**协议固定常量**，不是部署配置参数。

| 项 | 定义 |
|---|---|
| 值 | `1_048_576`（1 MiB，`0x00100000`） |
| 性质 | 协议固定常量；所有兼容节点硬编码同一值 |
| 理由 | 若为部署参数，各节点配置不同会导致同一帧在 A 接受、在 B 拒绝（`FRAME_TOO_LARGE`），破坏扫描确定性；固定常量保证相同逻辑输入产生相同判定 |
| 验证 | 所有节点对 `record_length > MAX_RECORD_LEN` 一律 `FRAME_TOO_LARGE` → `RECOVERY_REQUIRED`（§5.5）；无需协商 |
| 扩容路径 | 需协议版本升级（新 magic/version + 新域常量），旧节点按未知版本 fail closed，不静默接受更大帧 |

### 5.5 帧布局与异常分类（保留 R3.2.3 §3.3/§3.5，本轮对齐域常量）

帧头偏移表沿用 R3.2.3 §3.3（magic `IAM2`/version `0x0002`/type/header_length=57/record_length/sequence/prev/payload_length/payload/payload_digest/commit_marker/record_digest/signature），`record_length = 193 + payload_length`，`MAX_RECORD_LEN = 1048576`。签名边界由"定长 64 字节 + 帧尾 + 总长约束"三重确定。`commit_marker`（ASCII `CMT\0END!`，8 字节）**只是结构完整性终止标记，不是原子/持久性证明**（D-P1/D-P2 未证）。

异常分类沿用 R3.2.3 §3.5（截断帧/长度不一致/溢出超长/digest 不符/签名无效/未知版本类型/重复 sequence/前序分叉），全部 → `RECOVERY_REQUIRED`。本轮新增两条类型专属异常到 §4.4 矩阵（`FORBIDDEN_*_FIELD`/`UNKNOWN_FIELD`）。

---

## 6. 阻断修复 3：Configuration Commit Point 与 First Side-effect Admission Gate 严格分离

### 6.1 Configuration Commit Point（只讨论配置记录自身）

**定义**：一条 COMMIT 帧被认定为"配置已提交"的**唯一**判定事件。其成立条件**仅**涉及配置记录链自身：

| 序 | 条件 | 判定主体 | 未满足时 |
|---|---|---|---|
| 1 | 帧结构完整（magic/version/header/length/marker，§5.5） | 恢复解析 | 帧不完整，不进入 commits |
| 2 | `payload_digest` / `record_digest` 自洽（域分离，§5.3） | 恢复解析 | `DIGEST_MISMATCH` |
| 3 | signature 验过、`key_id` 已知未撤销 | 恢复解析 | `SIGNATURE_INVALID`/`UNKNOWN_KEY` |
| 4 | `previous_record_digest` 链连续、sequence 连续 | 恢复解析 | `PREV_DIGEST_MISMATCH`/`SEQ_GAP` |
| 5 | 单写者序列化约束成立（§5.2） | Writer + 恢复 | `FORK_AT_SEQUENCE`/`DUP` |
| 6 | 逐类字段验证通过（§4.3.1） | 恢复解析 | 对应 `MISSING_*`/`FORBIDDEN_*`/`*_MISMATCH` |
| 7 | 配置版本单调、内容等价无分叉、`≥ min_base` | 恢复解析 | `VERSION_REGRESSION`/`FORK_SAME_VERSION` |
| 8 | 达到声明持久等级（当前仅承诺 D-P0，`ARCH`） | 部署声明 | 不得声称已提交于更强模型 |
| 9 | 完整前缀扫描与恢复验证通过（§4.2 全阶段） | 恢复解析 | 任一 `RR(...)` |

**明确禁止加入的条件**（这些属于后续门控，不是配置提交条件）：首次业务副作用、外部业务系统执行结果、业务 Receipt、业务执行成功/失败、外部 exactly-once、双端运行时 ACTIVE 状态。

**Commit Point 的唯一产出**：`ConfigState = CONFIG_COMMITTED`（附带 `current`/`valid_prefix`）。它**不**产出 `EXECUTION_READY`。

### 6.2 First Side-effect Admission Gate（独立门控）

**定义**：在某个已提交配置下，允许某个具体 `operation_id` 首次产生对外副作用的判定门。其依赖：

| 条件 | 验证主体 | 数据来源 | 失败状态 | 可重试 | 可回滚 | 继续服务 |
|---|---|---|---|---|---|---|
| 1. Configuration Commit Point 已成立 | 恢复解析 | §4.2 输出 | `CONFIG_NOT_COMMITTED`→`RECOVERY_REQUIRED` | 否 | 否 | 否 |
| 2. SERVING_ADMITTED 已验证（§7.2） | 恢复解析 | type 3 帧 + 绑定 | `SERVING_NOT_ADMITTED` | 需补准入事件 | 否 | 否（禁止首次副作用） |
| 3. 当前 activation 未被撤销/替代 | 门控 | COMMIT + 信任根 `revocation_epoch` | `CURRENT_REVOKED` | 否 | 否 | 否 |
| 4. 信任根与授权配置仍有效 | 双端加载器 | E1/E2 字段 | `TRUST_ROOT`/`EXPIRED` | 否 | 否 | 否 |
| 5. 执行器当前恢复状态允许业务执行 | Executor | §8 三阶段 + 本地状态 | `RECOVERY_REQUIRED`/`OUTCOME_UNKNOWN` | 受控 | 否 | 否 |
| 6. Journal/ExecutionStore 一致性门禁通过 | Executor | G2 判定 + `verify_integrity`（S18/S19） | `LOCAL_STATE_DIVERGED`/`ROLLBACK_SUSPECTED`→`RECOVERY_REQUIRED` | 受控 | 否 | 否 |
| 7. 本次 operation 授权与 binding 验证通过 | Executor 四门 + Journal 身份核对 | `pending` binding + one-shot capability（S20） | `ToolExecutionDenied`/`*_MISMATCH` | 否 | 否 | 否 |
| 8. 不存在该 operation 的 `OUTCOME_UNKNOWN` 冲突状态 | 业务恢复 | §7.3/§9 判定表 | `OUTCOME_UNKNOWN` | 受控（需外部证据） | 否 | 否 |

**关键**：条件 1 成立（配置已提交）**不等于**门整体通过；条件 2–8 任一失败，均不得放行首次副作用。门控产出 `EXECUTION_READY`（仅当 1–8 全过且 operation 级校验通过）。

### 6.3 状态转换图（7 状态，明确合法/禁止转换）

```
CONFIG_NOT_COMMITTED
   │ [COMMIT 过 §6.1 全部条件]
   ▼
CONFIG_COMMITTED ────────── [撤销/被新 activation 替代] ──► CONFIG_NOT_COMMITTED (或 CURRENT_REVOKED)
   │ [SERVING_ADMITTED 验证通过 §7.2]
   ▼
SERVING_ADMITTED (serving_state 派生值)
   │ [First Side-effect Gate 1–8 全过]
   ▼
EXECUTION_READY ──── [operation 进入执行] ────► (执行中，持久化状态见 §9)
   │                                                    │
   │ [无可信结果证据]                                    ├─ [RESULT+Store 一致] ─► EXECUTION_READY (可返回原 Receipt)
   ▼                                                    │
EXECUTION_OUTCOME_UNKNOWN ◄──────────────────────────────┘ [不可区分/不可查]
   │ [外部可信证据 或 人工受控恢复 §9.4]
   ▼
EXECUTION_READY 或 保持 OUTCOME_UNKNOWN

任意状态 ── [帧损坏/分叉/签名失败/快照不一致] ──► RECOVERY_REQUIRED
RECOVERY_REQUIRED ── [完整恢复扫描通过 §4.2] ──► CONFIG_COMMITTED (重新派生 serving_state)
```

**合法转换**（均有明确条件）：
- `CONFIG_NOT_COMMITTED → CONFIG_COMMITTED`（§6.1 全过）
- `CONFIG_COMMITTED → SERVING_ADMITTED`（§7.2 事件验证）
- `SERVING_ADMITTED → EXECUTION_READY`（§6.2 门 1–8 全过）
- `EXECUTION_READY → EXECUTION_OUTCOME_UNKNOWN`（无可信结果证据）
- `EXECUTION_OUTCOME_UNKNOWN → EXECUTION_READY`（外部可信证据/人工受控，条件升级）
- `任意 → RECOVERY_REQUIRED`（异常）
- `RECOVERY_REQUIRED → CONFIG_COMMITTED`（完整重扫通过，重新派生）

**禁止转换**：
- `CONFIG_NOT_COMMITTED → SERVING_ADMITTED`（未提交不得准入）
- `CONFIG_COMMITTED → EXECUTION_READY` 直跳（未过 SERVING_ADMITTED 与门控）
- `SERVING_NOT_ADMITTED → EXECUTION_READY`（准入未成立）
- `EXECUTION_OUTCOME_UNKNOWN → 自动重新执行`（必须经外部证据/人工）
- `RECOVERY_REQUIRED → 无验证直接恢复服务`（必须完整重扫）
- `EXECUTION_OUTCOME_UNKNOWN → 自动生成新 operation_id`（禁止绕过不确定状态）

### 6.4 `SERVING_NOT_ADMITTED` 与 `CONFIG_NOT_COMMITTED` 的区分

| 状态 | 含义 | serving_state 派生值 |
|---|---|---|
| `CONFIG_NOT_COMMITTED` | 无有效 COMMIT（前缀无 COMMIT/被撤销） | 未定义（无配置可派生） |
| `SERVING_NOT_ADMITTED` | COMMIT 有效但无有效 SERVING_ADMITTED 事件 | `NOT_ADMITTED` |
| `SERVING_ADMITTED` | COMMIT 有效且事件验证通过 | `SERVING_ADMITTED` |

若 COMMIT 已成立但无有效 SERVING_ADMITTED：配置保持 `CONFIG_COMMITTED`，`serving_state = NOT_ADMITTED`，**不允许首次业务副作用**，**不允许事后补写事件追认已发生副作用**（§7.3）。

---

## 7. 阻断修复 2：SERVING_ADMITTED 派生与完整绑定

### 7.1 唯一决定：SERVING_ADMITTED 是首次业务副作用的强制前置事件

- 首次业务副作用**必须**先有经 §4.3.3 验证的 `SERVING_ADMITTED` 事件；
- 配置 COMMIT 已成立但事件缺失：`serving_state = NOT_ADMITTED`，禁止首次副作用；
- **禁止事后补写事件追认已发生的副作用**（先执行后补证窗口）；
- 事件是强制前置，不构成 Commit Point，不是业务副作用事实。

理由：若不强制，则 COMMIT 成立即可放行副作用，等于把"配置提交成立"偷换为"服务准入成立"，正是本轮要修的边界混淆。

### 7.2 完整派生算法（补全所有 validate_*）

```python
def derive_serving_state(validated_frames, commits, activation_id):
    # 1. 找唯一有效 COMMIT
    commit = find_unique_valid_commit(validated_frames, commits, activation_id=activation_id)
    if commit is None:                      return "NOT_COMMITTED"
    if commit.revoked:                      return RR("CURRENT_REVOKED")

    # 2. 找引用该 COMMIT 的准入事件（按 commit_record_digest，非仅 activation_id）
    admits = find_serving_events(
        validated_frames,
        commit_digest=commit.record_digest,   # 关键：按摘要引用，非仅 activation_id
    )
    if not admits:                          return "NOT_ADMITTED"

    # 3. 唯一性（一个 COMMIT 至多一个有效 SERVING_ADMITTED）
    validate_unique_serving_event(admits)     # §7.3：>1 冲突 → RR
    admit = admits[0]

    # 4. 五项绑定 + 顺序 + 签名（全部已通过 §4.3.3 字段验证，此处复核派生一致性）
    validate_commit_event_order(commit, admit)          # admit.sequence > commit.sequence
    validate_activation_binding(commit, admit)          # activation_id/activation_sequence ==
    validate_config_version_binding(commit, admit)      # config_version ==
    validate_joint_decision_binding(commit, admit)      # joint_decision_digest ==
    validate_event_signature(admit, commit.actor_key)   # 签名者 = COMMIT 激活主体

    return "SERVING_ADMITTED"
```

**各 `validate_*` 的输入/输出/失败条件**：

| 函数 | 输入 | 输出 | 失败条件 | code |
|---|---|---|---|---|
| `find_unique_valid_commit` | frames, commits, activation_id | 唯一 COMMIT 或 None | 0 命中→None；>1 命中（不同摘要同 activation_id）→`RR` | `ACTIVATION_ID_REUSE` |
| `find_serving_events` | frames, commit_digest | type3 帧列表 | 0→空列表；按 `commit_record_digest == commit_digest` 过滤 | — |
| `validate_unique_serving_event` | admits | 唯一事件 | 同 digest 多份→幂等去重；同 commit 不同 digest→`RR` | `SERVING_EVENT_CONFLICT` |
| `validate_commit_event_order` | commit, admit | 通过/`RR` | `admit.sequence <= commit.sequence` | `ADMISSION_BEFORE_COMMIT` |
| `validate_activation_binding` | commit, admit | 通过/`RR` | `activation_id`/`activation_sequence` 任一不等 | `ACTIVATION_MISMATCH`/`ACTIVATION_SEQ_MISMATCH` |
| `validate_config_version_binding` | commit, admit | 通过/`RR` | `config_version` 不等 | `VERSION_MISMATCH` |
| `validate_joint_decision_binding` | commit, admit | 通过/`RR` | `joint_decision_digest` 不等 | `JOINT_DECISION_MISMATCH` |
| `validate_event_signature` | admit, actor_key | 通过/`RR` | 签名者 ≠ actor_key 或验签失败 | `ADMISSION_SIGNER_MISMATCH`/`ADMISSION_SIGNATURE_INVALID` |

### 7.3 冲突与重复事件处理（默认 fail closed）

| 情况 | 裁决 | 理由 |
|---|---|---|
| 一个 COMMIT 允许几个 SERVING_ADMITTED | 至多 1 个有效；`RE_ADMISSION_AFTER_RECOVERY` 需先撤销原事件（本规范版本不支持撤销，故实际至多 1） | 避免状态歧义 |
| 重复的完全相同事件（同 `record_digest`） | 幂等去重（帧级去重已在 §4.2 阶段 2 完成） | 同一事件多份不改变派生 |
| 同一 COMMIT 对应两个不同事件（不同 digest） | `SERVING_EVENT_CONFLICT` → `RECOVERY_REQUIRED`，不自动择一 | fail closed |
| 不同 COMMIT 共享 `activation_id` | §4.2 阶段 2 `ACTIVATION_ID_REUSE` → `RECOVERY_REQUIRED` | activation_id 唯一 |
| 事件在 COMMIT 之前（sequence 更小） | `ADMISSION_BEFORE_COMMIT` → `RECOVERY_REQUIRED` | 禁止先准入后提交 |
| 事件签名有效但 `commit_record_digest` 错误 | `ADMISSION_DANGLING_COMMIT` → `RECOVERY_REQUIRED` | 引用锚无效 |
| 事件链完整但 `activation_sequence` 不一致 | `ACTIVATION_SEQ_MISMATCH` → `RECOVERY_REQUIRED` | 绑定不一致 |

### 7.4 首次副作用准入与"不得追认"

- 派生 `serving_state = SERVING_ADMITTED` 是门控条件 2（§6.2）的**前置**；
- 若在恢复扫描时发现"已有业务副作用证据（RESULT/Store 行）但无 SERVING_ADMITTED 事件"：这是历史不一致，**不得**通过补写事件追认；配置层仍 `serving_state = NOT_ADMITTED`，业务层按 §9 处理 `OUTCOME_UNKNOWN`/受控恢复；
- 配置层派生与业务层恢复（§8/§9）**互不调用**，仅通过 `activation_id`/`config_version` 绑定（§7.4 of R3.2.3 保留）。

---

## 8. 阻断修复 4：P6-B2 状态重估（与源码证据匹配）

### 8.1 三个层次严格区分

**ARCH（设计层）**：保守恢复策略规定——INTENT 无 RESULT 且无可信外部证据时，状态为 `OUTCOME_UNKNOWN`，禁止自动 redispatch（R3.2.3 §8.3 保留）。作为协议设计，这一策略是清晰且可审查的。

**SRC（源码层）**：检查现有源码是否真正实现全局恢复门控。本轮从 `305a7d6` 实际核对 8 项（§2.3）：

| 检查项 | 源码事实 | 覆盖? |
|---|---|---|
| 所有 dispatch 入口是否有统一恢复门控 | `execute_with_journal` 是唯一带恢复门控的编排入口（S19）；`registry.dispatch` 唯一调用点（S20） | **架构上统一，但门控不完整（见下）** |
| 普通 `execute` | E1 模式禁用（S20：only execute_e1 may dispatch） | 是（E1 模式） |
| E1 `execute_e1` | 四门 + one-shot capability（S20） | 是 |
| recovery 后调度入口 | `_replay_behind` NO dispatch（S15）；但 `execute_with_journal` 在 `g2=="OK"` 且 local=None 且 RESULT=None 时**继续到 append_intent + dispatch**（S19） | **否——存在自动 redispatch 路径** |
| 并发请求 | `BEGIN IMMEDIATE` 服务端序列化（S18） | 是（共享存储） |
| 新 operation_id 绕过原 operation_id 的路径 | 本地幂等键 `(operation_id, phase)`（S7）；不同 operation_id 无法本地识别为同动作（R3.2.3 §8.1） | 否（无法识别，属 D 模型限制） |

**决定性源码事实（S19）**：`execute_with_journal` 在 `g2=="OK"`（或 BEHIND 且 replay 追平）后，若本地 status 为 None（Store 无完成行）且 `get_entry(RESULT)` 返回 None（无 RESULT），流程继续到 `(4) append_intent` → `(5) execute_e1`，其中 `execute_e1 → _dispatch_and_seal → registry.dispatch`（S20）。即：

> **在 R3.2.3 §8.1 证明的不可区分状态（INTENT 已持久化、RESULT 缺失、Store 无行）下，现有源码会自动 redispatch。** 这与 ARCH 的"禁止自动 redispatch"策略**不一致**。因此 P6-B2 的"本机策略已成立"在 SRC 层**不成立**——源码未实现该全局门控。

**TEST-RUN（运行层）**：本轮不运行测试。历史 R5 测试断言存在（`TEST`），但断言覆盖的是"replay 不 dispatch"（B1）与幂等返回原 Receipt，**不覆盖**"不可区分状态下禁止 redispatch"这一命题。不得把历史测试写成 TEST-RUN，也不得把断言存在写成该命题已验证。

### 8.2 P6 性质表重裁（P6-B2 变更）

| 性质 | 定义 | ARCH 状态 | SRC 状态 | TEST 状态 | 依赖假设 | 最终裁决 |
|---|---|---|---|---|---|---|
| P6-A | 本地 operation_id/phase 幂等 | 支持 | 支持（S7 双层权威） | 断言存在（本轮无 RUN） | 服务端序列化 S18 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| P6-B1 | Journal replay 不 dispatch | 支持（R1） | 支持（S15 原文 NO dispatch） | 断言存在 | 无 | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P6-B2** | OUTCOME_UNKNOWN 不自动 redispatch | **支持（§8.1 ARCH 策略）** | **不支持（S19 存在自动 redispatch 路径；门控 `TODO`）** | **无该命题断言** | 需新增恢复门控（§8.3） | **`NOT_ESTABLISHED`（SRC 层未实现；ARCH 策略清晰但非源码能力）** |
| P6-B3 | 有可信未执行证据后受控执行 | 支持（§7.3） | 不支持（S16 无外部证据接口） | 无 | 外部证据 C/D/E `DEPLOY-UNKNOWN` | `NOT_ESTABLISHED` |
| P6-C | 外部副作用 exactly-once | — | S9 原文否认 | — | 外部幂等/事务 `DEPLOY-UNKNOWN` | `NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`） |
| P6-D | Receipt 与本地 Journal 记录一致 | 支持 | 支持（S13/S10 恢复原 Receipt） | 断言存在 | 外部真实结果未证 | `ESTABLISHED_UNDER_ASSUMPTIONS`（限本地一致） |

### 8.3 P6-B2 的实现前置条件（TODO，不写成已实现）

要使 P6-B2 从 `NOT_ESTABLISHED` 升级，必须新增（均 `TODO`）：

1. 在 `execute_with_journal` 的恢复判定中，增加一项：`INTENT` 已存在但无 RESULT 且 Store 无行时，**不进入 dispatch**，直接进入 `OUTCOME_UNKNOWN` 受控恢复路径（当前 S19 会继续 dispatch）。
2. 该门控必须覆盖所有 dispatch 入口（S20 显示入口统一，可行）——但需实际实现并测试。
3. 需新增 `TEST` 断言覆盖该命题，并经 `TEST-RUN` 验证。
4. 需明确"外部可信未执行证据"的接入点（C/D/E，`DEPLOY-UNKNOWN`）。

在这些完成前，P6-B2 只能是 `NOT_ESTABLISHED`，不得因 ARCH 策略清晰而标为通过。

### 8.4 不得推导清单（本轮加强）

- P6-B1 成立 **不推出** P6-B2（B1 是 replay 行为，B2 是不确定状态下禁止 redispatch——S19 证明源码未实现 B2）；
- P6-B2 的策略定义 **不推出**源码已实现全局门控（本轮核心纠正）；
- P6-A 成立 **不推出** P6-C；
- P6-B2 **不推出** P6-B3；
- Receipt 签名有效（S13）**不推出**外部业务结果真实（S9）；
- Journal 完整性（S2）**不推出**外部执行真实性；
- 配置 Commit Point（§6.1）**不推出**副作用 exactly-once，也**不推出**服务准入；
- `TEST` 断言存在 **不等于** `TEST-RUN`。

---

## 9. 阻断修复 5：RESULT 写入中断场景（真实持久化状态裁决）

### 9.1 真实执行顺序（严格按源码，S17/S18/S19）

以基线 `305a7d6` 为准，一次带 Journal 的执行在 `write_transaction` 的 `BEGIN IMMEDIATE`（S18）内，真实顺序为：

```
1. 取得 ExecutionStore 事务锁：BEGIN IMMEDIATE（write_transaction，S18）
2. 本地 dedup：SELECT * FROM executions WHERE operation_id=?（S17 _execute_once_body）
3. 检查 Journal INTENT：judge_g2_state + local status + get_entry(RESULT)（S19 步骤 0–3）
4. 追加 INTENT（需要时）：append_intent（S19 步骤 4）
5. 执行外部 dispatch：result = execute() = registry.dispatch(...)（S17 / S20）
6. 生成 Execution Receipt：receipt = make_receipt(...)（S17）
7. 追加 Journal RESULT：before_commit(receipt（含原始 Receipt）)（S17，INSERT 之前）
8. INSERT ExecutionStore 完成行：INSERT INTO executions(...)（S17）
9. COMMIT 事务：con.commit()（S17；before_commit 异常会 rollback）
```

**顺序不变纪律**：步骤 5（外部 dispatch）在步骤 8（本地完成行 INSERT）之前；步骤 7（Journal RESULT）在步骤 8 之前。任何把顺序写错（如"先 INSERT 再 dispatch"）的矩阵均无效。

### 9.2 四类持久状态分离

| 状态类 | 检查项 | 可信度 |
|---|---|---|
| **A Journal** | INTENT 是否存在；RESULT 是否存在；RESULT 是否完整帧；签名是否有效；RESULT 是否与 INTENT binding 匹配；查询是否可用 | signed（S2/S4/S5），但仅"记录器"，非执行证明（S9） |
| **B ExecutionStore** | 完成行是否存在；`state` ∈ {SUCCEEDED,FAILED}；`binding_digest` 匹配；`receipt_json` 存在且完整；本地事务 COMMIT 与否 | 本地 DB 约束（S14）；无 IN_PROGRESS 行 |
| **C 外部业务系统** | 能否查询；有无可信回执；支持幂等键/共享事务否；有无外部执行确认记录 | 全部 `DEPLOY-UNKNOWN`（S16 无接口） |
| **D 进程内状态** | dispatch capability `consumed`；pending context；当前进程是否重启 | **进程内存，崩溃即丢失，不作持久证据** |

**三条铁律（本轮重申）**：
- Journal RESULT 完整存在 **不等于** ExecutionStore 已提交（步骤 7 在 8 之前，中间崩溃即 Saga window，S9 原文）；
- ExecutionStore 无完成行 **不等于**外部 dispatch 未发生（步骤 5 在 8 之前，S14/S17）；
- RESULT 半帧 **不能**当作有效 RESULT（§5.5 帧完整性判定）；
- 幂等索引 fallback（S7 `find_signed_entry`）**不能凭空恢复不存在的原始结果**——它只在 signed Journal 确有该 Entry 时返回原 Entry，无 Entry 时返回 None。

### 9.3 RESULT 中断恢复矩阵（15 场景，5 要素 + 四类状态）

格式：`Journal(A) / Store(B) / 外部(C) / 进程(D) → 可恢复证据 → 允许动作 → 禁止动作 → 最终状态`。

| # | 场景 | A Journal | B Store | C 外部 | D 进程 | 可恢复证据 | 允许动作 | 禁止动作 | 最终状态 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | INTENT 尚未写入 | 无 | 无行 | 未发生 | 有效 | 无 | 正常流程（重算 binding） | — | `CONFIG_COMMITTED`+待准入 |
| 2 | INTENT 写入中 | 半帧残缺 | 无行 | 未发生 | 有效 | 无有效 INTENT | 扫描确定后重试 | redispatch | `RECOVERY_REQUIRED`（配置侧 §4.5） |
| 3 | INTENT 已提交、尚未 dispatch | signed INTENT，无 RESULT | 无行 | 未发生（本机不可证） | 有效 | INTENT + 无 RESULT | 受控恢复（需外部证未执行） | **自动 redispatch（S19 当前会做，须加门控）** | `OUTCOME_UNKNOWN`（ARCH；SRC 当前会 dispatch） |
| 4 | dispatch 已开始 | signed INTENT | 无行 | 未知 | consumed | 仅 INTENT | 外部查询（C 可用时） | 自动 redispatch；假定未执行 | `OUTCOME_UNKNOWN` |
| 5 | dispatch 完成、Receipt 未生成 | signed INTENT | 无行 | 已发生（可能） | 消失 | 仅 INTENT | 人工/外部核查 | 自动生成 Receipt；redispatch | `OUTCOME_UNKNOWN` |
| 6 | Receipt 已生成、RESULT 未写 | signed INTENT | 无行 | 已发生（可能） | 消失 | 仅 INTENT | 人工/外部核查 | 补写 RESULT 冒充已提交 | `OUTCOME_UNKNOWN` |
| 7 | RESULT 完整提交、Store 未 INSERT | INTENT+signed RESULT（完整帧） | 无行 | 已发生（Saga window，S9） | 消失 | RESULT（含原始 Receipt） | 恢复原始 Receipt；**H1′ 下不自动 INSERT Store 行**（S19 `_reconcile_recovered_with_store` 缺行 fail closed） | 自动 INSERT Store；re-sign；re-dispatch；推进 cursor | `OUTCOME_UNKNOWN`（RESULT 可信但 Store 缺行，本机策略 fail closed） |
| 8 | Store INSERT 已执行但事务未 COMMIT | INTENT+RESULT | 行存在但未 COMMIT（回滚后无行） | 已发生 | 消失 | RESULT | 扫描 RESULT 恢复 Receipt；Store 行一致性检查 | 假定已提交；re-sign | 取决于 RESULT+Store 一致性；不一致 `RECOVERY_REQUIRED` |
| 9 | Store COMMIT 成功 | INTENT+RESULT | 完成行（SUCCEEDED/FAILED） | 已发生 | 消失 | RESULT + Store 行（四字段一致） | 恢复并返回原始 Receipt（S7/S10/S13） | re-sign | `EXECUTION_READY`（返回原 Receipt） |
| 10 | RESULT 已存在但本地索引缺失 | signed RESULT（权威） | 完成行可能存在 | 已发生 | 消失 | signed Journal（fallback `find_signed_entry`，S7） | 回退扫描 signed Journal 返回原 Entry | 假定索引缺失=未执行；append 重复 RESULT | 依 RESULT+Store 一致性 |
| 11 | Journal 查询失败 | 查询 `JournalClientError` | 未知 | 未知 | 消失 | 无（查询不可用） | fail closed；保留全部证据 | 假定无 RESULT=未执行；dispatch | `OUTCOME_UNKNOWN` |
| 12 | RESULT 与 INTENT `binding_digest` 不匹配 | INTENT+RESULT（binding 冲突） | 未知 | 未知 | 消失 | 冲突证据 | 拒绝；人工核查 | 自动择一；redispatch | `RECOVERY_REQUIRED` |
| 13 | 同 operation_id 不同 binding_digest | 幂等冲突（`OperationBindingConflict`，S17） | 冲突 | 未知 | 消失 | 冲突证据 | 拒绝 | 覆盖原绑定 | `RECOVERY_REQUIRED` |
| 14 | 不同 operation_id 指向相同业务动作 | 新 operation_id 无幂等命中 | 无行 | 已发生（可能） | 消失 | 无（本地无法识别同动作） | `OUTCOME_UNKNOWN`；人工核查 | 自动合并；自动生成新 operation_id 绕过 | `OUTCOME_UNKNOWN` |
| 15 | RESULT 半帧（写中崩溃） | 残缺 RESULT 帧 | 无行 | 已发生（可能） | 消失 | 无有效 RESULT（半帧无效） | 按场景 3–6 保守处理 | 把半帧当有效 RESULT；redispatch | `OUTCOME_UNKNOWN` |

### 9.4 OUTCOME_UNKNOWN 最终规则与人工恢复

落入 `OUTCOME_UNKNOWN` 时：保留原 `operation_id`、原 `binding_digest`、原 INTENT；禁止自动 redispatch；禁止生成新 `operation_id` 绕过；不得重签代表业务成功的 Receipt（S9 NEVER re-sign）；进入外部查询（C 可用时，`DEPLOY-UNKNOWN`）或人工受控恢复（`TODO`）。

**人工受控恢复流程**（`TODO`，定义要素但声明未实现）：

| 要素 | 要求 |
|---|---|
| 授权主体 | ADMIN/决定者 + 独立审计员双签（`ARCH`；具体角色 `DEPLOY-UNKNOWN`） |
| 证据要求 | 外部系统可信回执或查询结果（绑定 operation_id + binding_digest + 外部业务对象）；无证据不得判"未执行" |
| 操作审计 | 每次人工裁决写入不可变审计日志（签名 + 时间戳 + 裁决理由）；本轮未设计具体格式（`TODO`） |
| 防重复执行 | 人工裁决后仍用原 operation_id 在外部幂等接口执行（若 C/E 存在）；无幂等接口时必须外部确认唯一执行（`DEPLOY-UNKNOWN`） |
| 失败策略 | 无法取得可信证据 → 保持 `OUTCOME_UNKNOWN`，不放行 |

### 9.5 与 R3.2.3 §8.5 的关键差异

| 场景 | R3.2.3 | R3.2.4 | 依据 |
|---|---|---|---|
| 6（RESULT 写中） | "幂等索引回退找原 Entry" | 半帧无效；按不可区分保守处理；不假定索引缺失=未执行 | S17 顺序 + §5.5 帧完整性 |
| 7（RESULT 已写、Store 未 INSERT） | "R1 恢复原 receipt" | RESULT 可信但 Store 缺行 → H1′ fail closed，`OUTCOME_UNKNOWN`，不自动 INSERT | S19 `_reconcile_recovered_with_store` |
| 新增 8/13/15 | 未单列 | Store 未 COMMIT / binding 冲突 / RESULT 半帧 | S17/S14 |
| 场景 3 | `OUTCOME_UNKNOWN`（ARCH），未指出源码会 dispatch | 明确 S19 当前会 dispatch，P6-B2 `NOT_ESTABLISHED`，须加门控 | S19 |

---

## 10. side_effect_evidence 信任模型（保留 R3.2.3 §7，本轮不重写）

- 两类证据分开：配置激活证据（C7-B）vs 业务执行证据（P6）；
- 6 来源 A–F（本地 Journal/ExecutionStore/外部查询/外部签名回执/共享事务幂等/人工带外）的完整性、认证、绑定、可回滚、可重放、证明能力见 R3.2.3 §7.2，本轮保留；
- 三条铁律：证据缺失 ≠ 副作用未发生；本地无 RESULT ≠ 外部未执行；Journal 签名有效 ≠ 外部执行真实；
- 配置恢复（§4.2）不读取任何业务执行证据；业务恢复（§8/§9）读取配置恢复结果作为授权前置，但不反向写入配置恢复；
- 当前源码仅 A/B 存在（`SRC`）；C/D/E `DEPLOY-UNKNOWN`（S16）；F `TODO`。

---

## 11. C7-A 标识与恢复扫描（关联复核，不重写）

### 11.1 保留项（R3.2.3 §9，本轮不变）

- `activation_id`：opaque string，仅相等比较 `==`，禁止 `<`/`<=`；
- `activation_sequence`：uint64 数值单调；
- `config_version`：uint64 单调不降；
- 中间损坏 fail closed；
- 并发快照无法证明 → `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED`。

### 11.2 本轮修改对 C7-A 的影响

| 关注点 | 本轮裁决 |
|---|---|
| 前序链计算 | 仍基于 `record_digest = SHA256(DOMAIN_RECORD || record_core)`（§5.1），链语义不变；域常量精确值见 §5.3 |
| 类型分派后字段读取 | §4.2 阶段 2/3 只用公共帧头字段（sequence/prev/digest），阶段 4 才读类型专属字段——消除 R3.2.3 对 WITNESS_ACK 误读 `config_version` 的问题 |
| 状态事件与序列命名空间 | SERVING_ADMITTED（type 3）与 COMMIT/WITNESS_ACK 共用全局帧 `sequence`；`activation_sequence` 与帧 `sequence` 独立命名空间，不互相推导（§11.3） |
| 固定 end_offset 快照 | 只读 `end_offset` 之前完整帧；writer 锁配合排除扫描期写入（§5.2）；不能检测整机快照回滚（须 D-P4 见证） |
| writer lock 与 scan lock 循环依赖 | writer 锁在写路径获取；scanner 只读固定 end_offset、不获取 writer 锁、不阻塞 writer；无循环依赖（`ARCH`）；若无法证明扫描期写入排除 → `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` |
| 失败策略 | 不可解析帧、中间损坏、重复序号冲突、前序摘要不匹配、同版本不同配置、activation 复用/冲突、未知版本/类型/密钥、SERVING_ADMITTED 冲突、任意尾部残缺、类型专属字段违规 → `RECOVERY_REQUIRED` |

### 11.3 序列命名空间区分

- 帧 `sequence`：append-only 日志的物理帧序号（公共帧头），全局连续无缺口，由单一 Writer 分配（§5.2）；
- `activation_sequence`：配置激活顺序（E2），数值可与帧 sequence 不同；
- 两者不得互相推导；`find_unique_valid_commit` 按 `activation_id` 找，事件顺序校验用帧 `sequence`（§7.2）。

---

## 12. C10 Schema（关联复核 + commit_record_digest 可变性修正）

### 12.1 本轮修改对 Schema 的影响

| 字段 | 归层 | 本轮变化 |
|---|---|---|
| `config_version` | E2 Activation State | 不变（R3.2.3 §10.1 已确认） |
| `commit_record_digest` | E3（帧级派生） | **可变性修正**：R3.2.3 §10.2 标"可变（帧级）"与"不可变帧内容派生值"冲突；本轮明确标为**不可变派生**（对某一已写帧，其 `record_digest = SHA256(DOMAIN_RECORD || record_core)` 固定不变；写入主体=帧计算，非运行时可变字段）。见 §12.2 |
| `served_state`/`first_side_effect_guard` | 已从不可变 COMMIT 移除 | 保持移除；派生 `serving_state` 不计入持久化字段 |
| `SERVING_ADMITTED` 事件字段 | E4* | 保持；本轮新增 `commit_record_digest`、`event_reason` 作为事件 payload 字段（§4.1.3），更新计数 |
| WITNESS_ACK 字段 | E3 | `external_witness_id`/`witness_counter`/`witness_receipt` + 新增 `confirmed_record_digest`（§4.1.2） |

### 12.2 完整 Schema 矩阵（逐字段，类型/可变/写入/验证/生命/摘要/签名/扫描）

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
| E2 | `sequence` | uint64 | 是 | Writer | 双端 | 单次帧 | 是（帧头） | 激活主体 | 是（§4.2） |
| E2 | `service_config_digest` | digest | 是 | 清单 | Service 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `executor_config_digest` | digest | 是 | 清单 | Executor 加载器 | 单次激活 | 是 | 清单签名 | 是 |
| E2 | `manifest_digest` | digest | 是 | 清单 | 双端 | 单次激活 | 是 | 清单签名 | 是（内容等价） |
| E2 | `decided_by` | string | 否（重部署变） | 决定文档 | 双端 | 决定 | 是 | `decided_by` | 是（验签） |
| E2 | `key_id` | string | 是（轮换） | ADMIN | 双端按 id 取公钥 | 密钥周期 | 否 | 按 id 验签 | 条件（fail closed） |
| E2 | `not_before` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（门控） |
| E2 | `expiry` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（撤销/租约） |
| E2 | `revocation_epoch` | uint64 | 是 | ADMIN/决定者 | 双端 | 撤销起点 | 是 | ADMIN/决定者 | 是 |
| E3 | `commit_record_digest` | digest | **否（不可变派生）** | 帧计算 | 双端重算 | 单帧（写入后固定） | 是（链摘要） | 激活主体（间接） | 是（前序链/事件引用） |
| E3 | `commit_state` | enum | 是 | 激活主体 | 双端 | 单次提交 | 是（payload） | 激活主体 | 是（状态判定） |
| E3 | `external_witness_id` | string\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（D-P4） |
| E3 | `witness_counter` | uint64\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（counter 单调） |
| E3 | `witness_receipt` | bytes\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（验签） |
| E3 | `confirmed_record_digest` | digest\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 是（payload） | 见证服务 | 条件（引用锚） |
| E3 | `joint_decision` | 完整 16 字段 JD 对象 | 是 | 决定者 + 激活主体 | 双端 | 单次激活 | 是（payload；派生 digest 不独立持久化） | 决定者 + 激活主体 | 是（绑定） |
| E3 | `durability_level` | enum D-P0..D-P4 | 是 | 激活主体 | 双端 | 单次提交 | 是（payload） | 激活主体 | 是（声明等级） |
| E4* | `SERVING_ADMITTED.activation_id` | opaque string | 是 | 激活主体 | 双端 | 状态事件 | 是（payload） | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.activation_sequence` | uint64 | 是 | 激活主体 | 双端 | 状态事件 | 是 | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.config_version` | uint64 | 是 | ADMIN 清单 | 双端 | 状态事件 | 是 | 激活主体 | 是（绑定） |
| E4* | `SERVING_ADMITTED.commit_record_digest` | digest | **否（引用即固定）** | 激活主体 | 双端 | 状态事件 | 是 | 激活主体 | 是（引用锚） |
| E4* | `SERVING_ADMITTED.joint_decision_digest` | digest | 是 | 决定者 | 双端 | 状态事件 | 是 | 决定者 | 是（绑定） |
| E4* | `SERVING_ADMITTED.event_reason` | enum\|ABSENT | 是 | 激活主体 | 双端 | 状态事件 | 是 | 激活主体 | 否（仅解释） |
| 派生 | `serving_state` | enum | 派生 | 恢复派生（§7.2） | 双端 | 运行时 | 否 | 否 | 否（由事件派生） |

> `E4*` = `SERVING_ADMITTED` 事件 payload 字段（E4 标记以区别顶层三层，仍属同一帧日志）；`派生` 字段不计入持久化字段总数。

### 12.3 字段计数（可由表格逐项复算，无重复计数）

| 类别 | 字段 | 数量 |
|---|---|---|
| E1 Trust Root 顶层 | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State 顶层 | activation_id, activation_sequence, config_version, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 13 |
| E3 Commit/Witness State 顶层 | commit_record_digest, commit_state, external_witness_id, witness_counter, witness_receipt, confirmed_record_digest, joint_decision, durability_level | 8 |
| **持久化顶层合计** | 6 + 13 + 8 | **27** |
| E4* 状态事件 payload 字段 | activation_id, activation_sequence, config_version, commit_record_digest, joint_decision_digest, event_reason | 6 |
| **全部持久化字段（含事件实例）** | 27 + 6 | **33** |
| 派生（不计入） | serving_state | 0 |

**与 R3.2.3 的差异**：R3.2.3 顶层 26 / 全部持久化含事件 30。本轮 E3 新增 `confirmed_record_digest`（+1），E4* 新增 `commit_record_digest`、`event_reason`（+2），故顶层 27、含事件 33。`commit_record_digest` 可变性从"可变（帧级）"改为"不可变派生"（本轮阻断修复关联项）。`activation_id`/`activation_sequence`/`config_version`/`joint_decision_digest`/`commit_record_digest` 在 E2/E3/E4* 是同一语义值的实例引用，按存储位置列但不重复计为不同实体（33 为字段实例总数）。派生 `serving_state` 不计入。
E3 的 `joint_decision` 槽位承载完整 JD 对象；`joint_decision_digest` 是由 JD 重算的派生比较值，不作为独立持久化输入字段。E4 `SERVING_ADMITTED.joint_decision_digest` 仍是引用/比较值，保持该槽位。R3.2.4 的 8/27/33 是**帧层字段实例计数**；R3.2.6 的 27/33/61 另外包含内嵌 JD 与 WitnessReceipt 展开字段，二者口径不同，不冲突。

---

## 13. C8/P3/P3′ 与 C9 状态（保持）

- **P3**（原始强实时双端 ACTIVE）：`NOT_ESTABLISHED`，原义不变。
- **P3′**（租约内有界陈旧性）：`DESIGN_CANDIDATE`，不冒充 P3，不作为放行已证依据；R3.2.2 §11.2 十项要素仍未验证（`TODO`）。
- **C9 Windows ACL**：`DaclView` 不保留 ACE 顺序（`SRC` S11）；L1-b/L2/L3 `UNKNOWN`；真实 Windows 多账户隔离测试未执行（本轮无 `TEST-RUN`）；canonical ordering 源码扩展 `TODO`；不声称 Windows 有效权限已验证。本轮仅更新交叉引用：`durability_level` 采用 D-P0–D-P4（§14.1），与 §12.2 一致；C9 结论不受本轮 Schema 变更影响。

---

## 14. 安全性质与持久性总表（两张独立分类）

### 14.1 持久性故障模型（D-P0–D-P4）

> 命名纪律：`D-P0`–`D-P4` 是持久性故障等级；`P1`–`P6` 是安全性质，二者不得混淆。

| 编号 | 故障模型 | 定位 | 保证 | 不保证 | 状态 |
|---|---|---|---|---|---|
| **D-P0** | 进程崩溃 | **协议假设/设计模型**（非源码实现、非测试验证、非部署验证） | 已 flush 完整帧可读（OS 正常、页缓存保留）；§4.2 前缀重建；尾部残缺可识别 | 内存未落盘态；半帧（保守 `RR`）；不声称本机软件已实现所需 flush 契约（S16） | **`ESTABLISHED`（`ARCH`，进程崩溃模型内，仅设计推论）** |
| **D-P1** | OS 崩溃 | 设计模型 + 部署依赖 | flush 成功则内容预期保留（未实测，S16） | 目录项持久化、未 flush 写入 | **`UNKNOWN`** |
| **D-P2** | 突然断电 | 部署依赖 | 仅 FUA+目录项落盘+电源故障实测通过才成立（本轮无） | 一般本地写入掉电持久 | **`NOT_ESTABLISHED`** |
| **D-P3** | 快照/管理员回滚 | 攻击者模型 | 本机无保证（S3） | 已提交不可回退、曾服务痕迹 | **`NOT_ESTABLISHED`** |
| **D-P4** | 见证失效/冲突 | 部署依赖 | 见证可信时可检出 D-P3 | 见证失陷/分区不可用 | **`DEPLOY-UNKNOWN`/`NOT_ESTABLISHED`** |

**D-P0 定位说明**：D-P0 的 `ESTABLISHED` 仅是 `ARCH` 层在"进程崩溃、OS 正常、页缓存保留"假设下的设计推论。它**不是**源码实现（S16 无 FUA/flush 契约）、**不是**测试验证（本轮无 TEST-RUN）、**不是**部署验证（`DEPLOY-UNKNOWN`/`PRODUCTION_WIRING_ABSENT`）。不得把 D-P0 的设计推论表述为系统已具备的持久化能力。

### 14.2 安全性质（P1–P6，含拆分）

| 性质 | 定义 | 依赖 | 证据 | 状态 |
|---|---|---|---|---|
| **P1** | 已提交版本不可回退 | 持久性模型；§4.2 扫描；min_base | `ARCH`/`SRC`/`UNKNOWN` | D-P0 内 `ESTABLISHED`；D-P1+ `NOT_ESTABLISHED` |
| **P2** | 实际配置绑定共同决定 | 双端摘要、不可变快照 | `ARCH` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P3** | 原始强实时双端 ACTIVE | 实时协调 | `ARCH` | **`NOT_ESTABLISHED`** |
| **P3′** | 租约内有界陈旧性 | 时钟/租约/密钥 | `ARCH` | **`DESIGN_CANDIDATE`** |
| **P4** | 激活决定不可重放 | sequence/epoch/签名/activation_sequence | `ARCH`/`SRC` | 协议层 `ESTABLISHED`；整机回滚 `UNKNOWN` |
| **P5** | 未知密钥或版本 fail closed | Trust Root key 状态机 | `ARCH`/`SRC` | 协议层 `ESTABLISHED`；实现 `TODO` |
| **P6-A** | 本地 operation_id/phase 幂等 | Journal 幂等索引 + signed 回退（S7） | `SRC`/`TEST` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P6-B1** | Journal replay 不 dispatch | R1 阶段（S15） | `SRC`/`TEST` | `ESTABLISHED_UNDER_ASSUMPTIONS` |
| **P6-B2** | OUTCOME_UNKNOWN 不自动 redispatch | 需新增恢复门控（S19 当前会 dispatch） | `ARCH`/`SRC`（反证 S19） | **`NOT_ESTABLISHED`（本轮变更）** |
| **P6-B3** | 有可信未执行证据后的受控执行 | 外部证据 C/D/E（`DEPLOY-UNKNOWN`） | `ARCH`/`SRC`（S16 无接口） | **`NOT_ESTABLISHED`** |
| **P6-C** | 外部副作用 exactly-once | 外部幂等/事务/查询（`DEPLOY-UNKNOWN`） | `DEPLOY-UNKNOWN`/`SRC`（S9 否认） | **`NOT_ESTABLISHED`（`EXACTLY_ONCE_NOT_ESTABLISHED`）** |
| **P6-D** | Receipt 与本地 Journal 记录一致 | 外部结果查询/绑定 | `ARCH`/`SRC`/`DEPLOY-UNKNOWN` | `ESTABLISHED_UNDER_ASSUMPTIONS`（限本地一致；外部真实结果未证） |

### 14.3 不得推导清单

- P6-A ⇏ P6-C；P6-B1 ⇏ P6-B2；P6-B2 ⇏ P6-B3；P6-B2 的策略定义 ⇏ 源码已实现全局门控；
- Receipt 签名有效（S13）⇏ 外部业务结果真实（S9）；Journal 完整性（S2）⇏ 外部执行真实性；
- 配置 Commit Point（§6.1）⇏ 副作用 exactly-once，也 ⇏ 服务准入成立；
- 服务准入成立 ⇏ 副作用已发生或未发生；本地无 RESULT ⇏ 外部未执行；
- D-P0 设计推论 ⇏ 系统已具备进程崩溃持久化能力（非源码/测试/部署）；
- P3′ ⇏ P3；`TEST` 断言存在 ⇏ `TEST-RUN`。

---

## 15. 综合故障时序矩阵（5 要素）

格式：`PRECONDITION → EVENT → PERSISTED STATE → RECOVERY DECISION → SERVICE DECISION`。

### 15.1 C7-B 配置持久化故障矩阵

| # | PRECONDITION | EVENT | PERSISTED STATE | RECOVERY DECISION | SERVICE DECISION |
|---|---|---|---|---|---|
| C1 | 无新配置 | commit 写前进程崩溃 | 旧帧完整，新版本仅内存 | 前缀止旧版 | 按旧版门控 |
| C2 | 无新配置 | commit 部分写进程崩溃 | 尾部残缺 | `TAIL_PARTIAL_PRESENT` → `RR` | 拒绝，受控恢复 |
| C3 | 旧版 ACTIVE | commit 写中 OS 崩溃 | 帧完好或缺失（D-P1 `UNKNOWN`） | 完好纳入；缺失止旧版且不可区分 | 完好按新版；否则 fail closed |
| C4 | 旧版 ACTIVE | 完整帧 append+flush 后崩溃 | 完整帧 | 前缀含新 COMMIT → `CONFIG_COMMITTED` | 门控通过后服务新版 |
| C5 | 完整帧 | 中间帧损坏 | 中间损坏 | `RECOVERY_REQUIRED`（不跳过） | 拒绝 |
| C6 | 完整帧 | 两 writer 并发 append | sequence 分叉/dup | `FORK_AT_SEQUENCE` → `RR` | 拒绝 |
| C7 | 多实例 | 第二实例尝试写 | 取锁失败 | 无新帧；第二实例 fail closed | 拒绝该实例写入 |
| C8 | 新版 ACTIVE | 整机快照回滚（D-P3） | 帧与痕迹一并回退 | 本机止旧版，不可检测曾服务新版 | 错误按旧版（边界外 `NOT_ESTABLISHED`） |
| C9 | 管理员权限 | 删最高帧/回滚文件 | 痕迹消失 | 本机不可检测（`UNKNOWN`） | 边界外；须带外核对 |
| C10 | 采用见证 | 见证计数 > 本地最高 sequence | 本地旧、见证新 | 检出回滚 → `RR` | 拒绝 |
| C11 | 采用见证 | 见证不可用/失陷（D-P4） | ack 缺失/冲突 | `RR` | fail closed |
| C12 | 尾部残缺 | 残缺帧对应版本有副作用 | 残缺帧 + 外部副作用 | `TAIL_PARTIAL_PRESENT` → `RR`（不用业务证据放行） | 拒绝；人工核对 |
| C13 | 状态事件 | 同 activation 两个 SERVING_ADMITTED | 事件冲突 | `SERVING_EVENT_CONFLICT` → `RR` | 拒绝 |
| C14 | 恢复 | COMMIT 与 SERVING_ADMITTED 的 activation 绑定不一致 | 绑定冲突 | `RR`（§7.2） | 拒绝 |
| C15 | 类型验证 | COMMIT 缺 activation_id / WITNESS_ACK 含 config_version | 字段违规 | `MISSING_COMMIT_FIELD`/`FORBIDDEN_CONFIG_FIELD_IN_WITNESS` → `RR` | 拒绝 |
| C16 | 类型验证 | 未知帧类型 type=4 | 未知类型 | `UNKNOWN_TYPE` → `RR` | 拒绝 |

### 15.2 P6 业务副作用恢复矩阵

见 §9.3 完整 15 场景表（含 A/B/C/D 四类状态、允许/禁止动作、最终状态）。

### 15.3 覆盖核对

普通进程崩溃（C1/C2、§9.3-1/2）、OS 崩溃（C3、§9.3-7/8）、部分写入（C2/§9.3-2/15）、中间记录损坏（C5）、并发写入（C6）、多 Service 实例（C7）、快照回滚（C8）、恶意管理员（C9）、Journal 重放（§9.3-3/9/10）、外部超时（§9.3-4/5）、已执行响应丢失（§9.3-5/6）、重复 operation_id（§9.3-13）、不同 operation_id 同动作（§9.3-14）、Receipt 丢失（§9.3-10）、外部结果不可查询（§9.3-11）、人工恢复冲突（§9.3-12/14）、类型字段违规（C15/C16）、RESULT 中断全序列（§9.3-3–9/15）——全部覆盖，每场景给出完整裁决，未用笼统 fail closed 代替推演。

---

## 16. R3.2.3 → R3.2.4 差异表

| 维度 | R3.2.3 | R3.2.4 | 性质 |
|---|---|---|---|
| `recover_config()` | 通用循环，只 type==1 查内容；WITNESS_ACK 误读配置字段 | 按帧类型分派，逐类专属 Schema + validate_* + 故障矩阵 | **阻断 1** |
| 帧类型 Schema | 未在 payload 层区分必需/可选/禁止字段 | 三类帧各自必需/可选/禁止字段表 | 阻断 1 |
| SERVING_ADMITTED 派生 | 仅按 activation_id 查找 | 按 commit_record_digest 引用 + 6 项 validate_* + 强制前置 + 冲突 fail closed | **阻断 2** |
| Commit Point vs 准入 | §5.1 8 项混列 | §6.1 仅配置条件（9 项）；§6.2 独立门（8 条件）；§6.3 七状态机 | **阻断 3** |
| 状态机 | 无显式 7 状态转换图 | 7 状态 + 合法/禁止转换 | 阻断 3 |
| P6-B2 | `ESTABLISHED_UNDER_ASSUMPTIONS`（本机策略） | **`NOT_ESTABLISHED`**（S19 存在自动 redispatch 路径，门控 `TODO`） | **阻断 4** |
| P6 性质表 | B1/B2/B3 分层 | 增加 ARCH/SRC/TEST-RUN 三层与源码证据核对 | 阻断 4 |
| RESULT 中断矩阵 | 12 场景，场景 6/7 简化 | 15 场景，真实 9 步顺序 + A/B/C/D 四类状态 | **阻断 5** |
| Writer/sequence | §3.4 WITNESS_ACK 写主体=外部见证（矛盾） | 单一物理 Writer；见证只签回执 | 关联 |
| 域分离常量 | 抽象名 `DOMAIN_*` | 精确字节值 + 版本规则 | 关联 |
| MAX_RECORD_LEN | "建议 1 MiB 配置常量" | 协议固定常量 1048576 + 一致验证 | 关联 |
| D-P0 | `ESTABLISHED(ARCH)` 未说明层次 | 明确为协议假设/设计模型，非源码/测试/部署 | 关联 |
| commit_record_digest 可变性 | "可变（帧级）" | 不可变派生 | 关联 |
| Schema 计数 | 顶层 26 / 含事件 30 | 顶层 27 / 含事件 33（+confirmed_record_digest + 事件2字段） | Schema |
| P3/P3′/C9 | NOT / DESIGN_CANDIDATE / UNKNOWN | 不变 | 保持 |
| 最终状态 | `READY_FOR_R3_2_3_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_4_INDEPENDENT_REVIEW` | 状态 |

> 本表只描述 R3.2.4 相对 R3.2.3 的设计差异，不表示 R3.2.3 已通过或已被重置；R3.2.3 独立审查 `REJECTED` 结论不变。

---

## 17. 未决问题、审查清单、证据分类与最终状态

### 17.1 未决问题与部署依赖

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | Windows 文件 API（WriteFile/FlushFileBuffers/LockFileEx）帧完整/掉电/锁语义（S16 无实现） | `UNKNOWN`/`TODO` | D-P0/D-P1 |
| Q2 | 外部单调见证服务是否部署、可信、可用 | `DEPLOY-UNKNOWN` | D-P3/D-P4 |
| Q3 | 单一物理 Writer 的 Windows 可验证实现与 stale 恢复 | `UNKNOWN`/`TODO` | §5.2 |
| Q4 | 并发快照 `end_offset` + generation 可验证实现 | `SNAPSHOT_CONSISTENCY_NOT_ESTABLISHED` | §11.2 |
| Q5 | **P6-B2 恢复门控实现**（S19 当前会 dispatch；需新增门控覆盖所有 dispatch 入口） | `TODO` | P6-B2 `NOT_ESTABLISHED` |
| Q6 | 外部业务副作用是否支持 operation_id 幂等/事务/查询（S16 无接口） | `DEPLOY-UNKNOWN` | P6-B3/P6-C |
| Q7 | 人工受控恢复流程（授权主体/证据/审计/防重复）具体设计 | `TODO` | §9.4 |
| Q8 | 帧编码/域常量/状态事件/类型分派恢复的实现 | `TODO` | §4/§5/§7 均为设计 |
| Q9 | `DaclView` 顺序扩展与真实 Windows 多账户测试 | `UNKNOWN`/`TODO` | C9 |
| Q10 | 强实时 P3 的同步屏障/共识机制 | `NOT_ESTABLISHED`/`TODO` | P3 |
| Q11 | P3′ 十项要素定义与实现部署验证 | `DESIGN_CANDIDATE`/`TODO` | §13 |
| Q12 | 生产装配（信任根/帧编码/状态事件/门控实际调用点） | `DEPLOY-UNKNOWN`（`SRC`: `PRODUCTION_WIRING_ABSENT`） | 全部保证实现前提 |

### 17.2 下一轮独立审查清单

建议优先攻击（按五项阻断修复排序）：

1. **§4 类型分派**：`recover_config()` 是否真按类型分派？WITNESS_ACK 是否还会被误读配置字段？三类 Schema 的必需/可选/禁止字段是否完备且无矛盾？
2. **§7 SERVING_ADMITTED 绑定**：`derive_serving_state` 的 6 项 validate_* 是否真闭合？按 `commit_record_digest` 引用 + 顺序 + 绑定 + 签名是否足以排除所有绑定绕过？"禁止事后追认"是否可被执行而非仅声明？
3. **§6 两概念分离**：Configuration Commit Point（9 项）与 First Side-effect Gate（8 条件）是否真的独立？7 状态转换图是否有未列出的非法转换？`CONFIG_COMMITTED → EXECUTION_READY` 是否可能被隐式直跳？
4. **§8 P6-B2 重估**：S19 的"g2=OK + local=None + RESULT=None 继续 dispatch"推断是否准确？是否遗漏了某道阻止 redispatch 的门控？P6-B2 `NOT_ESTABLISHED` 是否与证据一致，还是过度保守/过度乐观？
5. **§9 RESULT 矩阵**：9 步顺序是否与 S17/S18/S19 逐字一致？15 场景的 A/B/C/D 状态判定是否自洽？场景 7"RESULT 可信但 Store 缺行 → OUTCOME_UNKNOWN"是否与 H1′（S19 fail closed）一致，还是应该有其他裁决？
6. **关联项**：域常量字节值（§5.3）是否与拼接顺序自洽、无跨用途重放？单一 Writer（§5.2）是否真解决 sequence 矛盾？Schema 33 字段是否可逐项复算、无重复计数？
7. **证据纪律**：是否把 ARCH 写成 SRC、把 TEST 写成 TEST-RUN、把设计门控写成源码已实现、把 D-P0 设计推论写成系统能力、把 P6-B2 策略写成已成立？本轮无测试运行是否如实？
8. **状态一致性**：§12.2 性质表、§14.1 持久性表、§15 故障矩阵、§6.3 状态机中的 P6-B2/P3/P3′/C9/D-P 状态是否完全一致？

### 17.3 证据分类汇总

| 分类 | 覆盖内容 |
|---|---|
| `SRC` | §2.3 的 S1–S20（基线 `305a7d6`，本轮 `git show` 实读）：S1–S16 沿用 R3.2.3 并复核；新增 S17（execute_once 真实顺序）、S18（write_transaction 锁范围）、S19（execute_with_journal 自动 redispatch 路径）、S20（唯一 dispatch 点 + E1 禁用普通 execute） |
| `TEST` | R5 既有测试断言（本文件引用但未新增/运行） |
| `TEST-RUN` | **无**；本轮未运行任何测试 |
| `ARCH` | §4–§15 全部协议设计、帧类型 Schema、类型分派恢复、状态机、绑定派生、域常量、门控、故障推演 |
| `UNKNOWN` | Windows 文件锁/flush/rename 掉电语义、外部系统幂等/查询能力、TPM/见证、C9 L1-b/L2/L3、快照可检测性、跨机时钟 |
| `TODO` | 类型分派恢复/域常量/单一 Writer/状态事件/P6-B2 门控/人工恢复流程的实现、DaclView 顺序扩展、密钥装配 |
| `DEPLOY-UNKNOWN` | 见证/TPM/密钥安装、外部副作用系统能力、生产装配（`PRODUCTION_WIRING_ABSENT`） |

### 17.4 最终边界声明

- 本轮按 R5.1.8 正式修订本文件与另外四份允许文件；未修改源码、测试、R3/R3.1/R3.2/R3.2.1/R3.2.2/R3.2.3 规范、独立审查报告、DEC01–04 或其他文件；未运行源码测试；未切分支、未 reset/clean/rebase/gc/prune、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- R3.2.3 的独立审查 `REJECTED` 结论不变；本文件不是对 R3.2.3 的覆盖或翻案；R3.1 的 `REJECTED` 不变。
- 本文件是**设计协议阻断修复**，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪，**不提供 exactly-once**。
- 保持：`P6-C = NOT_ESTABLISHED`、`P6-B2 = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、H1′/H2 `DESIGN_HOLD` 未解除。
- **最终状态：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`**。不进入生产装配，不进入 B6-C / WITNESS_ACK decoder，不启动 R-B/R-C 或 R3.2.5，不宣称 APPROVED 或生产级安全。完成后停止，等待独立审查。


## 18. R5.1.8 正式规范修订记录（本轮覆盖层）

> 本节是 R5.1.8 的**正式执行解释**。若本文件早期章节的旧表述与本节冲突，以本节与 §4.1.1、§4.1.2、§4.2、§4.3.1、§4.3.2、§4.4、§5.3.1、§12.2/§12.3 为准；旧表述仅作历史修订记录，不再作为当前执行规则。

| 项目 | R5.1.8 裁决 |
|---|---|
| COMMIT payload | v1 = 13 个 TLV，tag 1–13 严格递增；外层 `tag(u8)||length(u32BE)||value`；payload ≤ 1,048,383B；tag 7 = 完整 16 字段 JD（≤ 1,218B） |
| `joint_decision_digest` | 从完整 JD 重算的逻辑比较值；不是签名对象、不是独立 COMMIT 物理字段、无独立 tag |
| `revocation_epoch` | 业务可选、缺省 0；canonical 物理上 tag 12 恒显式 uint64 BE 0；物理缺失 fail closed |
| 顶层字符串 | `decided_by == JD.decider_id`、`key_id == JD.actor_key_id`；严格 UTF-8、非空、禁 NUL；无独立 128B 上限、无 normalization |
| 验签 | 严格解析 JD → `decider_key_id → decider_keys` 验 `decision_signature` → `actor_key_id → actor_keys` 验 `activation_confirmation_signature` → 守卫比较 → 重算 digest 比较；不得把 digest 传给验签函数 |
| 恢复顺序 | Stage A 公共帧验证 → Stage B `validate_commit_frame` 逐帧产生 `CommitValidationOutcome`（VALID 持有 `CommitValidationFact`，失败持有确定错误码与源 sequence，不抛全局异常）→ Stage C 消费全部 outcome 逐位置完成 COMMIT 专属全局检查 → Stage D 建立 `Prefix-Aware ValidatedCommitIndex` → Stage E 用前序唯一 `ValidatedCommitAnchor` 验证依赖记录（先检查索引不变量，再按 §18.3.3 冻结优先级传播 `PREFIX_INVALID` / `PREFIX_UNKNOWN`）→ Stage F 阶段一最终判定并独立检查完整日志；最终 `COMMIT_PRECHECK` 仅在阶段一全部适用检查之后产生 |
| Anchors | `COMMIT_CANDIDATE_SCAN` 只清点；`ValidatedCommitAnchor` 是 Stage D 索引中的逐帧内部事实；`COMMIT_PRECHECK` 是 Stage F 最终全局判定；三者不得混用，索引不得早于 Stage C 建立。selector 先查索引内部不变量，破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法且规则穷尽 |
| 单体验证边界 | `validate_commit_frame` 只做单帧可独立完成的验证；不读取/比较任何 WITNESS_ACK、SERVING_ADMITTED 或其他 COMMIT；跨帧绑定全部在 Stage E 用锚点执行 |
| WITNESS_ACK | 四个逻辑外层字段与签名边界已固定；**截至本节**外层 TLV tag/顺序/长度前缀/schema/domain 仍 `UNSPECIFIED/BLOCKED`，type 2 decoder 不得启动；当前状态见 §5.3.1 / §5.3.2（`D2-AUTH-001` 已正式批准四项，decoder `NOT IMPLEMENTED`） |
| 版本映射 | `(0x0002, type 1) → COMMIT payload v1 / T1 / IAM2-PAYLOAD-v1\0`；未知组合 fail closed；不得按 payload 猜测版本 |
| 计数 | E3 槽位 8、顶层 27、含 E4* 33 不变；R3.2.6 的 61 为含内嵌对象的另一口径 |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；仅待独立审查，不表示 APPROVED，不启动 B6-C 或 WITNESS_ACK decoder。

### 18.1 R5.1.8.1 审查修正记录

| 修正项 | 结论 |
|---|---|
| 修正 A：COMMIT 单体验证边界 | `validate_commit_frame(fr, trust_root, deployment_ctx)` 只做单帧可独立完成验证，成功返回 `CommitValidationFact`（R5.1.8.4 起由 `CommitValidationOutcome` 承载，失败不抛全局异常）；移除对 Witness Receipt 字段 10、SERVING_ADMITTED digest、外层镜像等跨帧比较 |
| 修正 B：索引建立时机 | Stage A 公共帧 → Stage B 单体事实 → Stage C COMMIT 全局检查 → Stage D `ValidatedCommitIndex` → Stage E 依赖记录 → Stage F 最终判定；索引不得早于 Stage C |
| 跨帧绑定 | 全部下移到 Stage E：字段 9 对锚点 `record_digest`、字段 10 对锚点 `joint_decision_digest`、activation 三元组、SERVING_ADMITTED 引用与外层镜像 |
| 未改变 | COMMIT 13 TLV、tag 7 完整 JD、tag 12 恒显式、JD 16 字段双签、Receipt v2、DEC03 九步顺序、8/27/33 计数、WITNESS_ACK 外层物理编码 `BLOCKED` |

### 18.2 R5.1.8.2 撤销时间语义覆盖层

> 本节只修正时间语义表达，不改变 COMMIT T1、JD 双签、Receipt v2、DEC03 九步顺序或 WITNESS_ACK 外层 `BLOCKED` 状态。若前文出现“当前撤销”“当前有效”等未限定时间边界的表述，一律按本节解释。

#### 18.2.1 既有规范事实与缺口

| 项目 | 既有规范事实 | 缺口 / 本轮处理 |
|---|---|---|
| activation revocation | R3.2.10 §4 只支持 `PER_ACTIVATION`；撤销帧绑定 `deployment_id` / `activation_id` / `activation_sequence` / `config_version` / `commit_record_digest` / `joint_decision_digest`；`ALL_FUTURE` 为 `UNSUPPORTED` | 原文未显式定义撤销记录从哪个日志 sequence 起生效，也未定义是否追溯改写更早前缀判断 |
| key revocation | Trust Root 的 `decider_keys` / `actor_keys` / `witness_keys` 均含 `revoked` / `revocation_epoch` / 有效期，验证时按键用途查表 | 原文未定义任意历史日志前缀的密钥状态重建；该缺口记为 `HIST-KEY-TIME`，本轮不擅自补成历史密钥时间线 |
| 当前状态 | R3.2.6 §8 定义 `S8 CURRENT_REVOKED` 为当前生命周期内 terminal，撤销优先于 S6/S7 恢复为可执行 | 该定义是“当前最终判定”，不是“历史签名事实被追溯删除” |
| sequence | 公共帧 sequence 连续、prev 链与摘要链构成日志顺序 | 原规范足以确定事件先后，但未把先后与撤销追溯语义绑定 |

**最小候选定义（待确认，不冒充既有冻结结论）**：activation revocation 从撤销记录所在日志 sequence 起影响当前状态；它不追溯改写更早日志前缀中已经成立的单帧签名有效性、历史锚点选择和依赖绑定事实。该候选定义与 `S8` 的“当前生命周期内 terminal”口径相容，但原规范尚无显式追溯条款，故标为 `PENDING_NORMATIVE_CONFIRMATION`。

#### 18.2.2 四类判断的时间边界

| 判断 | 阶段 | 输入 | 输出 | 禁止事项 |
|---|---|---|---|---|
| A. COMMIT 单帧密码学与身份有效性 | Stage B | 单帧 COMMIT、`trust_root`、由本次验证上下文固定的适用验证时刻 `t_stage_b`、部署上下文 | 不可变 `CommitValidationFact` 或 fail closed | 不读取其他 COMMIT、WITNESS_ACK、SERVING_ADMITTED、activation revocation；不把未来日志事件引入单帧验证 |
| B. COMMIT 前缀全局结构约束 | Stage C | Stage B 的全部 `CommitValidationFact`，按 COMMIT 日志顺序 | 有序 `CommitPrefixFact` 与逐位置前缀状态 | 只检查 `activation_sequence` / `config_version` 单调、同版本内容冲突、`activation_id` 唯一性等全局不变量；不输出当前配置有效性，不裁决当前撤销，不输出单一全日志布尔值 |
| C. 历史锚点选择与依赖绑定 | Stage E | Prefix-Aware `ValidatedCommitIndex` 与依赖记录 D 的 `sequence`；已验签引用字段只在九步顺序第 6 步做绑定比较，不参与候选选择 | 唯一 `ValidatedCommitAnchor` 或明确 fail-closed 原因 | 不使用未来日志、raw candidate、未过 Stage C 的 COMMIT；selector 不读取 Receipt 未验签字段；不把 D 之后的撤销记录倒灌进 D 的前缀 |
| D. 当前最终恢复判定 | Stage F / `COMMIT_PRECHECK` | 阶段一全部适用检查完成后的完整已验证前缀、当前 Trust Root 状态、当前 activation revocation、当前有效期检查 | 最终 `COMMIT_PRECHECK` 及恢复分类前置结论 | 不把历史锚点曾经有效等同于当前仍有效；不因当前撤销改写历史绑定或签名有效性；`VALID_COMMIT_PRESENT` 只能在全部适用检查后产生 |

Stage B 的 `t_stage_b` 是**本次单体验证的适用时刻**，不是从后续日志读取出来的时间；`HIST-KEY-TIME` 仍为缺口。Stage E 使用的是已由 Stage B 生成的事实，并在 D 的前缀边界内选择锚点；Stage F 才把当前撤销纳入最终判定。

#### 18.2.3 `ValidatedCommitIndex` 的时间语义

`ValidatedCommitIndex` 保存的不是“当前有效”布尔值，而是以下可审计事实：

1. Stage B 单帧验证事实：`record_digest`、activation / configuration 事实、完整 JD 派生事实、单体验证通过状态与适用验证时刻；
2. Stage C 全局检查结果：单调性、同版本内容一致性、`activation_id` 唯一性及冲突裁决；
3. 可供历史前缀选择的 `sequence`、`activation_sequence`、`config_version`、`config_content_identity` 和 `activation_id`；
4. 明确排除项：raw candidate、未来 COMMIT、状态未知、冲突或歧义 COMMIT 不得进入索引；当前撤销状态不得作为唯一字段覆盖历史事实。

| 查询 | 输入 | 输出 | 判定依据 |
|---|---|---|---|
| Stage E 历史查询 | D 的 `sequence`、Prefix-Aware 索引中 `sequence < D.sequence` 的合格 COMMIT；已验签引用字段只在第 6 步比较，不参与选择 | 唯一前序 `ValidatedCommitAnchor` 或 `INTERNAL_INDEX_INVARIANT_VIOLATION` / `COMMIT_PREFIX_INVALID` / `unknown_code` / `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` / `AMBIGUOUS` / 对应冲突码 | D 所在日志位置的前缀事实；selector 不读取 Receipt 未验签字段；`PREFIX_INVALID` 不回退更早 VALID COMMIT；禁止读取 D 之后的 activation revocation 或新 activation |
| Stage F 当前查询 | 全量已验证前缀、完整索引、当前 Trust Root、当前 activation revocation、当前有效期 | 最终 `COMMIT_PRECHECK`、当前是否 `REVOKED` | 当前验证时刻与完整前缀；历史绑定事实保留，但当前可执行性可被撤销关闭 |

#### 18.2.4 前序锚点选择算法

对依赖记录 D：

1. **前序边界**：只考虑 `c.sequence < D.sequence` 的 COMMIT；`c.sequence >= D.sequence` 的未来 COMMIT 一律排除。
2. **合格候选**：只考虑 `ValidatedCommitIndex` 中已完成 Stage A–C 的 COMMIT；raw candidate、未过 Stage B/C、状态未知、冲突或歧义 COMMIT 不可作为锚点。
3. **规则排序**：在合格候选中按既有 activation/configuration 语义确定适用锚点：`activation_sequence` 更大者代表更新的 activation；`config_version` 单调不减且同版本内容必须一致；若 D 携带 activation 三元组或 `commit_record_digest`，选出的锚点必须与这些已验签字段逐项相等。不得仅凭“取最大 sequence”覆盖这些语义。
4. **旧 COMMIT 被替代**：后续有效 COMMIT 只取代“当前配置”的地位；旧 COMMIT 仍是其自身历史前缀内的有效事实，不被追溯删除。
5. **冲突处理**：相同 `activation_sequence` 按 `ACTIVATION_SEQ_NOT_MONOTONIC`；重复 `activation_id` 按 `ACTIVATION_ID_CONFLICT`；同 `config_version` 不同内容按 `FORK_SAME_VERSION`；这些是 Stage C 全局冲突，不降级为“多个 COMMIT 即歧义”。
6. **无候选 / 未验证 / 未来 / 未知**：前序无合格 COMMIT → `COMMIT_ANCHOR_MISSING`；只有未来 COMMIT 且 D 显式引用未来 digest → `COMMIT_ANCHOR_FUTURE`；raw candidate 未通过 Stage B/C → `UNVALIDATED` fail closed；候选状态未知 → `CONFIG_LAYER_UNKNOWN` fail closed。
7. **`AMBIGUOUS` 的唯一条件**：在应用上述全部规则后，仍存在两个或以上同等合格、同等最新且无法依规范确定唯一锚点的候选，才允许 `AMBIGUOUS`。多个正常前序 COMMIT 且可唯一选出最新锚点时，必须接受，不得判为歧义。

### 18.3 R5.1.8.3 历史前缀隔离与锚点选择契约

> 本节只收敛历史前缀事实、完整日志最终状态、锚点选择与 Receipt 验签顺序的数据依赖。R5.1.8.2 的撤销时间语义、C-V23、`HIST-KEY-TIME` 与最小候选定义继续有效，均不因本节升级为已冻结结论。

#### 18.3.1 两类有效性必须分离

| 判断 | 范围 | 输入 | 输出 | 禁止事项 |
|---|---|---|---|---|
| Historical Prefix Validity | `P(D) = { frame \| frame.sequence < D.sequence }` | 截至 D 之前位置的 `CommitValidationFact` 与逐位置前缀状态 | 该前缀是否成立、是否存在唯一合格锚点 | 不读取 D 及之后的 COMMIT、撤销、新 activation 或未来日志事件 |
| Complete Log Validity | 完整恢复日志 | 全部 `CommitPrefixFact`、当前 Trust Root、当前状态 | 完整日志最终状态与最终 `COMMIT_PRECHECK` 前置结论 | 不得因早期前缀成立而跳过最终检查；不得把历史锚点有效等同当前有效 |

`C1 -> W1 -> C2(conflicting)` 允许得到 `W1 historical prefix = ACCEPT`、`complete log = REJECT`。这不是接受最终无效日志，而是保留历史事实与最终状态的区别。

#### 18.3.2 Stage C 前缀事实与 Stage D 索引契约

Stage C 必须按 COMMIT 日志顺序逐位置输出 `CommitPrefixFact`，至少包含：

```text
CommitPrefixFact {
    commit_sequence,
    commit_validation_outcome,      // VALID 时内含 CommitValidationFact
    prefix_global_status,           // PREFIX_VALID / PREFIX_INVALID / PREFIX_UNKNOWN
    prefix_error_source,            // {commit_sequence, error_code, error_class} 有序集合
    activation_sequence_state,
    config_version_state,
    activation_id_state,
    applicable_conflicts
}
```

必须满足：

1. 单帧验证事实不可被后续事件覆盖。
2. 每个 COMMIT 对应的前缀全局状态可独立按位置查询。
3. 后续 COMMIT 新增的冲突只影响该冲突位置及之后的前缀状态。
4. 未来 COMMIT 不得进入更早 D 的历史前缀。
5. 不得只保留一个 `current_valid: bool` 代表所有历史时刻。
6. 已发生冲突的前缀中，后续 COMMIT 不得继续作为正常有效锚点。
7. Stage F 仍执行完整日志检查，不得为保留早期前缀而忽略最终不变量。

Stage D 建立 `Prefix-Aware ValidatedCommitIndex`，同时保存单帧事实与对应前缀状态。索引可以保存所有 `CommitValidationFact`，但必须能回答“截至该 COMMIT 所在位置，前缀是否满足适用全局约束”。

#### 18.3.3 `select_validated_commit_anchor` 输入边界

冻结调用契约：

```python
candidate_anchor = select_validated_commit_anchor(
    prefix_aware_index,
    dependency_sequence=fr.sequence,
)
```

该函数只接受前缀索引与依赖记录 sequence；不读取 Receipt 字段 9（`commit_record_digest`）、字段 10（`joint_decision_digest`）、未验签 activation 三元组、witness identity，也不得根据未验签 Receipt 字段挑选“最匹配”的 COMMIT。若任何现有函数签名含 Receipt 对象，必须证明其未验签字段不参与选择，或移除该数据依赖。

返回 `AnchorSelection`，至少含以下字段（字段名可调整，语义必须全部表达）：

```text
AnchorSelection {
    invariant_violation: bool,       // 索引内部不变量是否被破坏
    prefix_status: PREFIX_VALID | PREFIX_INVALID | PREFIX_UNKNOWN,
                                     // 来自 D 的历史前缀事实，不得由候选集合反推
    prefix_error_sources: ordered collection,
                                     // 每项含原始错误码、错误类别、源 COMMIT sequence
    unknown: bool,                   // prefix_status == PREFIX_UNKNOWN 时为真
    unknown_code: optional code,     // 对应 UNKNOWN fail-closed 错误码
    status: SELECTED | MISSING | FUTURE | AMBIGUOUS,
    anchor: optional ValidatedCommitAnchor
}
```

`prefix_status` 必须取自对应 dependency sequence 的历史前缀事实（`CommitPrefixFact`），不得由候选集合事后反推；`prefix_error_sources` 必须保留原始错误码、错误类别与源 COMMIT sequence。`PREFIX_INVALID` 与 `PREFIX_UNKNOWN` 不得降级为普通 `MISSING`，也不得混入 `COMMIT_ANCHOR_AMBIGUOUS`。

**冻结的 selector 判断优先级**（调用方与 selector 内部必须一致）：

1. 检查索引内部不变量 → 破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`，fail closed；
2. 检查 D 的依赖前缀是否存在确定性 `INVALID` → `prefix_status = PREFIX_INVALID`；
3. 检查是否存在 `UNKNOWN` → `prefix_status = PREFIX_UNKNOWN`；
4. 检查合法前序锚点 → 无则 `MISSING`；
5. 检查未来引用 → `FUTURE`；
6. 检查合法索引下是否真正无法唯一确定 → `AMBIGUOUS`；
7. 以上全部通过才返回唯一 `SELECTED` 锚点。

INVALID 与 UNKNOWN 同时存在时按 `确定性 INVALID > UNKNOWN > VALID` 裁决：INVALID 优先，不得降级为 UNKNOWN。前缀合法性一旦被破坏，不得继续从候选集合中挑选更早锚点——`PREFIX_INVALID must never fall back to an earlier VALID COMMIT`。

| 情况 | 判据（举例） | 结果 |
|---|---|---|
| A 索引不变量破坏 | 一个 dependency prefix 内两个同等最新且均标记为合格的锚点；`INVALID` COMMIT 被错误写入合格候选；`PREFIX_INVALID` COMMIT 被错误标记为可选锚点；index entry 与其 `CommitPrefixFact` 不一致；索引声称某 COMMIT 已通过 Stage C 但缺少相应前缀事实 | `INTERNAL_INDEX_INVARIANT_VIOLATION`，fail closed；不得误报为普通 `AMBIGUOUS` |
| B 依赖前缀确定性失效 | D 之前的前缀中存在单帧 `INVALID` COMMIT 或 Stage C 确定性冲突（单调性回退 / 同版本内容冲突 / `activation_id` 冲突） | `prefix_status = PREFIX_INVALID` → `COMMIT_PREFIX_INVALID`（携带 `prefix_error_sources`）；不得回退更早 VALID COMMIT，不得混为 `MISSING` / `AMBIGUOUS` |
| C 依赖前缀无法建立 | D 之前的前缀证据不足 / 外部状态无法确定（无确定 INVALID） | `prefix_status = PREFIX_UNKNOWN` → `unknown_code` 对应 fail-closed 错误（携带 `prefix_error_sources`）；不得冒充确定 INVALID |
| D 合法索引下的选择失败 | 无可用前序锚点；引用未来 COMMIT；应用全部合法规则后仍无法唯一确定 | 分别 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` / `COMMIT_ANCHOR_AMBIGUOUS` |

`COMMIT_ANCHOR_AMBIGUOUS` 只在情况 D 且索引本身全部不变量通过、前缀状态为 `PREFIX_VALID` 时使用。在现有 Stage C 全局不变量下，两个同等最新且均合格的锚点不可由合法日志产生；若协议约束分析表明情况 D 的歧义不可构造，应如实记为防御性 selector 测试，不得放宽协议不变量以制造歧义。

锚点候选预选只依赖日志位置和已验证的 COMMIT 前缀索引；它是后续绑定的输入，不是字段绑定、接受判定或最终有效 COMMIT。Trust Root 验证、Witness 内层验签与三个外层镜像比较仍按 R3.2.6 §6.6 的 DEC03 九步顺序执行；若最终 `COMMIT_PRECHECK` 未通过，不得把候选锚点提升为最终有效 COMMIT。

#### 18.3.4 重点反例

| 场景 | 日志 | 预期 |
|---|---|---|
| A | `C1 -> W1 -> C2(conflicting)` | `W1` 历史绑定 ACCEPT；完整日志 REJECT；早期 `C1` 事实不被追溯改写 |
| B | `C1 -> C2(conflicting) -> W1` | `W1` 不得使用冲突位置之后的无效锚点；按既有失败分类拒绝 |
| C | `C1 -> W1 -> C2(future)` | `W1` 的锚点选择排除 `C2`；未来 COMMIT 不倒灌 |
| D | Receipt 字段 9 指向 `C2` 但内层签名无效 | Trust Root / 内层验签阶段失败；不得通过未验签字段 9 反向挑选 `C2` |
| E | `C1(valid) -> W1(valid) -> C2(invalid single-frame)`；D = `W1` | `W1` 历史前缀 ACCEPT，`C2` 及其后前缀 `PREFIX_INVALID`，完整日志 REJECT；`C2` 原始错误码与 sequence 保留 |
| F | `C1(valid) -> C2(invalid single-frame) -> W1`；D = `W1` | `W1` 不得使用 `C2`，不得跳过 `C2` 重构造有效前缀；历史绑定 REJECT，完整日志 REJECT |

#### 18.3.5 不变项

本节不改变 COMMIT 13 TLV、tag 7 完整 JD、JD 双签、`joint_decision_digest` 重算、Receipt v2、DEC03 九步、counter 状态裁决、R5.1.8.2 撤销时间语义候选定义或 `HIST-KEY-TIME` 缺口；WITNESS_ACK 外层物理编码**截至本节**仍 `UNSPECIFIED/BLOCKED`，D-2 后的当前状态见 §5.3.1 / §5.3.2。`Prefix-Aware ValidatedCommitIndex` 与 COMMIT decoder 均未在代码实现，继续 `TODO`/`BLOCKED`。

### 18.4 R5.1.8.4 单帧失败隔离与索引不变量错误分类闭合

> 本节只修正两个独立审查发现：① COMMIT 单帧失败不得提前终止恢复流程并破坏更早历史前缀；② 索引内部不变量破坏不得归类为普通锚点歧义。R5.1.8.2 / R5.1.8.3 的其余结论、Stage A–F 职责、DEC03 九步顺序与全部冻结项均不改变。R5.1.8.5 在 §18.4.6 追加第三个修正：`PREFIX_INVALID` 从 selector 到 Stage E 的显式传播与两条依赖记录路径的统一 fail closed，不改变本节的既有结论。

#### 18.4.1 `CommitValidationOutcome` 结果模型

```text
CommitValidationOutcome {
    status,              // VALID | INVALID | UNKNOWN
    source_sequence,     // 源 COMMIT 帧 sequence
    fact,                // 仅 VALID：不可变 CommitValidationFact
    code                 // 仅 INVALID/UNKNOWN：确定错误码 / 未知原因
}
```

- `VALID`：单帧验证成功，持有不可变 `CommitValidationFact`。
- `INVALID`：单帧验证失败，持有确定错误码及源帧 sequence；不得伪装成 `UNKNOWN`。
- `UNKNOWN`：仅在规范已有证据不足、外部验证状态无法确定时使用。
- Stage B 按日志顺序逐条处理 COMMIT，把 outcome 附着到对应 sequence；单帧失败只终结该帧的验证，**不抛全局异常、不丢弃此前事实、不把 INVALID COMMIT 当作有效候选**。完整错误信息保留供 Stage C 与 Stage F 使用。这不是忽略错误，也不是允许无效 COMMIT 被使用。

#### 18.4.2 Stage C 前缀错误传播

Stage C 消费按 sequence 排序的全部 outcome，为每个位置生成 `CommitPrefixFact`：

1. 前缀状态只依赖该位置及之前的 COMMIT outcome；后续 INVALID COMMIT 不得反向污染更早前缀。
2. `INVALID` 从其所在位置起使该位置及之后的前缀进入 `PREFIX_INVALID`；`UNKNOWN` 进入 `PREFIX_UNKNOWN`（已 `PREFIX_INVALID` 时保持）；状态单调不改善。
3. 之后的 `VALID` COMMIT 不得自动清除已发生的前缀错误；错误来源 `prefix_error_source` 必须包含发生错误的 COMMIT sequence 与原始错误类别。
4. 不得静默删除无效 COMMIT 后把剩余序列当作连续有效历史；全部 outcome 原样传给 Stage D/F。

#### 18.4.3 Stage D 合格锚点资格

索引 entry 至少保存：单帧 outcome、`commit_sequence`、前缀状态、前缀错误来源、`eligible_anchor_candidate`。只有同时满足：① outcome 为 `VALID`；② 所在位置前缀状态为 `PREFIX_VALID`；③ 满足 §18.2/§18.4 的 activation/config 选择规则，才可进入合格锚点候选集合。`INVALID` / `UNKNOWN` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 的 COMMIT 一律不得进入候选集合，但其事实必须保留在索引中。若 D 的前缀内已出现 `INVALID` / `UNKNOWN` 位置的 COMMIT，selector 不得忽略该位置并回退到更早的 `VALID` COMMIT 拼接“看似有效”的前缀；必须按 `PREFIX_INVALID` / `PREFIX_UNKNOWN` 返回对应 fail-closed 分类。

#### 18.4.4 Stage E / Stage F 分离

- Stage E：对依赖记录 D，`P(D) = { frame | frame.sequence < D.sequence }`，只读取 D 之前的前缀状态。D 之前前缀有效时，后续 COMMIT 单帧失败不改变该历史判断；D 之前已有无效 COMMIT 时，D 不得使用该前缀中的后续锚点；存在 `UNKNOWN` 时按既有 fail-closed 规则拒绝确定性接受；禁止跳过 INVALID COMMIT 重拼有效前缀。
- Stage F：独立检查完整日志。完整日志中只要存在适用的 `INVALID` COMMIT 单帧结果，即不得接受；不得因某个 WITNESS_ACK 在其历史前缀上成功而接受含后续无效 COMMIT 的日志。明确区分 `Historical Prefix Accepted != Complete Log Accepted`。
- 典型场景 `C1(valid) -> W1(valid) -> C2(invalid single-frame)`：W1 历史前缀 ACCEPT；C2 所在位置及之后前缀 `PREFIX_INVALID`；完整日志 REJECT。历史 ACCEPT 仅表示 W1 的历史绑定与前缀事实成立，不表示整份日志通过最终恢复。

#### 18.4.5 selector 错误分类闭合

selector 输入边界仍冻结为 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)`，不增加 Receipt 字段、未验签 activation 三元组或 witness identity 输入。它先检查索引内部不变量（详见 §18.3.3）：索引 entry 与 `CommitPrefixFact` 不一致、INVALID/PREFIX_INVALID 条目被标为可选锚点、一个 prefix 内两个同等最新且均标合格、声称通过 Stage C 却缺前缀事实等，一律 `INTERNAL_INDEX_INVARIANT_VIOLATION` 并 fail closed。只有索引自身全部不变量通过且前缀状态为 `PREFIX_VALID`、应用全部合法规则后仍无法唯一确定，才使用 `COMMIT_ANCHOR_AMBIGUOUS`；缺失 / 未来分别按 `COMMIT_ANCHOR_MISSING` / `COMMIT_ANCHOR_FUTURE` 分类，`PREFIX_INVALID` 按 `COMMIT_PREFIX_INVALID`、`PREFIX_UNKNOWN` 按对应 UNKNOWN fail-closed 错误分类。C-V34 与 C-V45 的错误分类一致，均为 `INTERNAL_INDEX_INVARIANT_VIOLATION`，不是正常合法日志下的普通歧义。

#### 18.4.6 `PREFIX_INVALID` selector → Stage E 传播闭合（R5.1.8.5）

本节只闭合一个审查阻塞项：`PREFIX_INVALID` 从 Stage C 的前缀事实，经 `CommitPrefixFact` → `Prefix-Aware ValidatedCommitIndex` → `AnchorSelection`，明确传播到 Stage E，并在 WITNESS_ACK / SERVING_ADMITTED 两条路径统一 fail closed。Stage A–F 职责、DEC03 九步顺序与全部冻结项均不改变。

**完整契约链**（每一环都不得丢失前缀失效事实）：

```text
CommitValidationOutcome（VALID/INVALID/UNKNOWN）
    ↓ Stage C 逐位置聚合
CommitPrefixFact（prefix_global_status, prefix_error_source）
    ↓ Stage D 建立索引（条目保留失败事实，但限制候选资格）
Prefix-Aware ValidatedCommitIndex
    ↓ selector（§18.3.3 冻结优先级）
AnchorSelection（invariant_violation, prefix_status, prefix_error_sources, status, anchor）
    ↓ Stage E 显式分支
fail-closed decision（INTERNAL_INDEX_INVARIANT_VIOLATION / COMMIT_PREFIX_INVALID /
                     unknown_code / COMMIT_ANCHOR_MISSING / ... / 唯一 anchor）
```

**核心安全要求**：`PREFIX_INVALID must never fall back to an earlier VALID COMMIT`。若 D 的依赖前缀中已出现确定性 `INVALID` COMMIT，`AnchorSelection.prefix_status = PREFIX_INVALID`，Stage E 必须直接返回 `COMMIT_PREFIX_INVALID` 并携带 `prefix_error_sources`，不得跳过该位置回退到更早的 `VALID` COMMIT 拼接“看似有效”的前缀。确定性 INVALID 优先于 UNKNOWN 与候选选择（`确定性 INVALID > UNKNOWN > VALID`）。

**两条依赖记录路径统一**：WITNESS_ACK（record type 2，§4.3.2）与 SERVING_ADMITTED（record type 3，§4.3.3）共用同一 `select_validated_commit_anchor(prefix_aware_index, dependency_sequence)` 与同一 §18.3.3 错误优先级。必须满足：

```text
same prefix facts => same selector result => same prefix failure classification
```

禁止以下任一情形：WITNESS_ACK 拒绝 `PREFIX_INVALID` 但 SERVING_ADMITTED 回退到更早锚点；一条路径把 `PREFIX_INVALID` 映射为 `MISSING`、另一条映射为 `AMBIGUOUS`；任一路径跳过 selector 直接按候选集合挑选 COMMIT。两条路径的锚点预选都不是字段绑定、也不是接受判定；Receipt 签名与字段绑定仍按 R3.2.6 §6.6 的 DEC03 九步顺序执行，selector 只作为第 6 步比较输入。

三个必检逻辑场景：① `C1(valid) -> W1 -> C2(invalid)`：W1 历史前缀 ACCEPT、C2 及之后 `PREFIX_INVALID`、完整日志 REJECT；② `C1(valid) -> C2(invalid) -> W1`：W1 的 `prefix_status = PREFIX_INVALID`，Stage E 返回 `COMMIT_PREFIX_INVALID`，不得回退 C1；③ `C1(valid) -> C2(unknown) -> W1`：W1 的 `prefix_status = PREFIX_UNKNOWN`，按 `unknown_code` fail closed，不得误报确定 INVALID，也不得回退 C1。

本节不改变：COMMIT 13 TLV、JD 16 字段与双签、`joint_decision_digest` 重算、Trust Root 公钥解析、Receipt v2 12 字段 / 11 TLV + 64B signature、Receipt Domain、DEC03 三方 digest raw 32-byte 精确比较、Writer 外层与 Witness 内层签名分离、DEC03 九步顺序、counter 状态裁决、activation revocation 生效 sequence / 追溯效力缺口、`HIST-KEY-TIME` 缺口、WITNESS_ACK 外层物理编码 `BLOCKED`。`CommitValidationOutcome` / `Prefix-Aware ValidatedCommitIndex` / selector / COMMIT decoder 均未在代码实现，继续 `TODO`/`BLOCKED`。