# B1-4.6-C2-C3-D2-R2 — Receipt 版本、Journal 读取与身份配置绑定修订

**阶段类型**：设计契约修订阶段（仅收紧 D2-R1 已冻结契约中的三处歧义，**不实现生产代码**，不运行部署实验）
**R2 固定基线**：`0dc662817bfc06b6c617cf00b4b02837cc72e201`（D2-R1 提交，parent `da54c497`）
**R1 基线（历史）**：`da54c4971af8f2fd9095ea957451415ebe0a46a9`（D2 提交，parent `e34f86a`）
**D2 原始基线**：`e34f86a02b803d2fcdc4267d9af26d24a4b8afe9`（D1-R1 提交，parent `59ce2ef`）
**本阶段分支**：`p2-5-1-c-2-c3-d2-identity-store-key-design`（沿用 D2 分支）
**唯一修改文件**：`docs/research/B2-3-1-B1-4-6-C2-C3-identity-store-key-design.md`（就地修订 D2 报告）
**前置资料**：`B2-3-1-B1-4-6-C2-C3-design-audit.md`、`B2-3-1-B1-4-6-C2-C3-deployment-facts.md`（含 R1 修订）、`B2-3-1-B1-4-6-C2-C3-deployment-model-design.md`（含 D1-R1 修订）

> 本阶段**不修改**生产代码、测试、Schema、配置、ACL 脚本；**不实现** R-A2/R-B/R-C；**不运行**测试或部署实验；**不声称** M2 已在真实多账户环境验证；**不重写或删除** D1/D1-R1/D2/D2-R1 的有效结论；**不扩大**到 D3 或 IAM 全局协调层实现。
> 本文档冻结的是**设计契约**，供后续 R-A2/R-B/R-C 独立实现任务包直接引用；冻结不等于已实现、不等于已测试、不等于已部署。
> **R1 修订范围**（依据 D2 独立审查"有条件通过"意见，已冻结）：六项——① 单值身份映射代码级强制；② Executor 进程本地 OS 身份绑定；③ Receipt 密钥生命周期语义；④ 实现依赖顺序；⑤ 读取侧归属约束；⑥ 路径 A 每次重新验签。R2 不回退、不重写 R1 六项。
> **R2 修订范围**（本阶段，严格受限三项）：A. 修正 Executor Receipt 类型引用并冻结 `executor_key_id`/V4 版本演进；B. 冻结 Journal 读取与 Replay 的兼容边界（异属 Entry fail closed，禁止过滤后子集进现有 Replay）；C. 明确配置摘要（仅检漂移）与 OS 进程身份认证职责边界。M2 基线、A2-1、B-3、C-1 均不重开；不引入 A2-2 票据、不新增外部身份服务；V4 为**待实现设计契约**，当前源码不支持，全文标 `TODO`。

## 证据来源标记

| 标记 | 含义 |
| --- | --- |
| `SRC` | 当前基线源码直接确认（文件 + 函数 + 行号） |
| `TEST` | 已有测试证据（测试文件 + 用例），仅证明被测逻辑，不等于端到端安全证明 |
| `ARCH` | 架构推导（基于源码/审计的结构性推论，未动态复现真实部署） |
| `DESIGN-OPTION` | 候选设计，待选择/待冻结 |
| `DEPLOY-UNKNOWN` | 尚未确认的部署事实，需部署方书面冻结 |
| `TODO` | 后续实现或验证事项 |

---

## 0. 执行摘要

本阶段以 **M2（多 Executor、独立 Journal、独立 ExecutionStore）作为当前工程原型的部署基线**，冻结 R-A2/R-B/R-C 三项设计契约与三路径统一检查点。重申边界：**M2 是当前原型工程选择，不是 IAM 最终架构的永久限制**；D1-R1 的 M3-A/M5 研究方向完整保留（§9）。

### 三项推荐（一句话版）
- **R-A2 推荐 A2-1**：OS 身份（**SID 为主键**）→ **强制单值** executor_id 绑定（配置加载时拒绝基数 ≠ 1）；Service 层与 Executor 层**双层**校验，Executor 用本进程真实 OS 身份经可信本地配置解析 executor_id，统一检查点覆盖三路径（含路径 A 短路点）。拒绝 A2-2（可信进程/实例票据）作为当前实现，理由是无可信进程身份基础设施、票据会扩大信任根且当前 OS 身份已足够（§1.3、§2.3、§2.5）。
- **R-B 推荐 B-3**：持久化 executor_id 归属字段（写入 `executions` 与 `e1c_status` 两表）+ 保留部署级独立 Store 隔离。拒绝 B-2（纯部署隔离）作为唯一保证，因文件路径/目录名/调用方传入值均非可信归属证明。
- **R-C 推荐 C-1**：Executor 客户端持有**可信公钥注册表**（executor_id + key_id → 公钥，含历史密钥与 Active/Retired/Compromised-Revoked 生命周期），与 Service 注册表内容寻址绑定；C-2 纯 Service 代验会使客户端丧失独立验签能力，C-3 作为 C-1 的强化演进方向保留（§4.3）。

### 三路径统一检查点
`调用者身份 → executor_id → INTENT 归属 → Entry 验签 → Receipt 验签 → Store 归属 → 本地状态写入`，三条路径**身份、归属与 Receipt 验签全部不可省略**。**R1 修正**：路径 A（本地幂等命中）**每次重新验证 Receipt**，不再允许"复用已验证结果"的短路省略——本地持久化 receipt 可被篡改、四字段核对不保护 Receipt 签名、且当前凭证无可信签署时间/序号佐证撤销前后，省略验签无法被证明安全（§5.3）。Entry 验签/Store 归属同样不可省略。

### 关键源码事实（本阶段锁定）
1. OS 身份由 Named Pipe client token 取得（`SRC` journal_identity.py:171-208, 211-243），非请求体字段。
2. `authorize()` 做三件事：OS-backed 校验 → claimed executor_id 在映射白名单 → 公钥存在（`SRC` :302-323）；`authorize_read()` 只查映射有键，**不绑定 executor_id、无 operation 级过滤**（`SRC` :325-333）。
3. `executor_public_keys` 是 `executor_id → 单一公钥`，**无 key_id、无历史、无轮换**（`SRC` journal_service_config.py:56, 134-152, 234-239）；allocation_trust_snapshots 虽有 key_id 层但属 Coordinator 信任，与 Executor Receipt 公钥**不同域**（`SRC` :61-65, 154-205）。
4. `executions`（execution_store.py:31-35）与 `e1c_status`（journal_backed_executor.py:117-121）**均无 executor_id 列**；`e1c_meta` 为全局单调游标（:122, 209-227）。
5. `executor_id` 在 `_UNSIGNED_ENTRY_FIELDS`（journal.py:112-119），被 entry_digest + entry_signature 覆盖；RESULT 的 executor_id 继承自已签名 INTENT（:401-436）。
6. 三路径均 fail-closed：路径 A 四字段核对（:975-979）、路径 B 先验 RESULT 再核对现有 Store 行（:988-996）、Replay 逐条核对且失败整事务回滚（:891-905）；**均不 INSERT、不 `restore_completed`、不 Dispatch、不重签**（`SRC`）。
7. `recover_result_from_entry` 用 `entry.get("executor_id")`（已签名）作 Receipt 验签的 `intent_executor_id`，用**单一注入** `_pubkey` 验签，**不比较当前进程身份**（`SRC` :314-367, :679）。
8. Entry 签名密钥（`journal_signing_key`）与 Receipt 签名密钥（executor key）是**两套独立密钥、两个验证位置**（`SRC` journal.py:52-54 vs journal_receipt_validator.py:208-221）。
9. **四类凭证/签名严格区分（R2 新增，`SRC`）**：
   - **Executor Execution Receipt**：定义在 `execution_receipts.py:11-22`，V1/V2/V3 精确字段集，`ExecutionReceipt{payload, signature_b64}`（:25-43），签名覆盖整个 payload（:46-48）；`completed_at` 是 Executor 自报整数（:85），**不是可信签署时间**。这是 R-C 要新增 `executor_key_id`/V4 的对象。
   - **D11 Transition Receipt**：定义在 `e1_receipts.py:38-58`（`d11-e1-transition-receipt-v1`，9 无符号字段 + `transition_digest`/`coordinator_signature`），由 Coordinator 签发——**与 Executor Receipt 完全不同，不得用它证明 Executor Receipt 字段**。R2 修正：D2-R1 §4.4 曾误引 `e1_receipts.py:44-58` 论证 Executor Receipt 无时间戳，已改（§4.4）。
   - **Allocation Receipt**：`allocation_receipts.py`，Coordinator 信任域，带 `coordinator_key_id`/`config_snapshot_id`（validator:106-128）。
   - **Journal Entry 签名**：`journal.py` 的 `entry_signature`，服务端密钥域，覆盖 `executor_id`/`payload_digest`/`seq`/`prev_digest`（journal.py:332-346）。
10. **Receipt 版本验证现状（`SRC` R2 新增）**：`validate_result_receipt`（journal_receipt_validator.py:142-229）只接受 `receipt_version ∈ (2,3)`（:162-166，未知版本 `RECEIPT_VERSION_UNSUPPORTED`），按精确字段集校验（:167-169），配对 envelope v1（v2）/v2（v3）（:180-185），用**单一注入** `executor_public_key` 验签（:148, :208-221）。**当前源码无 V4、无 `executor_key_id`、无按 key_id 选公钥逻辑——V4 全部为待实现设计契约（`TODO`）**。

---

## 1. 冻结 M2 部署假设（任务 A）

### 1.1 M2 的精确定义
M2 = 多 Executor，各自拥有**独立的 Journal Service 进程 + 独立 Journal DB + 独立幂等库 + 独立密钥配置 + 独立 ExecutionStore + 独立 E1CLocalState**。每个 Executor 只与自己的 Journal Service 通信，只读写自己的 Store。全局协调与审计层（M5）**本阶段不实现**（§9）。

### 1.2 八项部署事实逐条冻结建议
| # | 部署事实 | 冻结建议 | 证据类型 |
| --- | --- | --- | --- |
| A1 | 每 Executor 独立 Journal Service？ | **是**：一配置 / 一 pipe / 一 Journal DB / 一幂等库 / 一签名密钥，天然按 Executor 实例化 | `SRC` journal_service_config.py:49-56；`ARCH` |
| A2 | 每 Executor 独立 Journal DB、幂等库、密钥配置？ | **是**：三者路径由 ServiceConfig 固定，不同实例不同路径 | `SRC` journal_service_config.py:49-53, 100-103；`DEPLOY-UNKNOWN`（真实路径分配） |
| A3 | 每 Executor 独立 ExecutionStore 与 E1CLocalState？ | **是**：且两者被强制同一 SQLite 文件（`A1_DB_MISMATCH`） | `SRC` journal_backed_executor.py:669-678 |
| A4 | Executor 进程与 Journal Service 进程 OS 身份？ | **分离**：Executor 以 `exec_acct` 类账户运行，Service 以 `jrnl_svc_acct` 类账户运行 | `SRC` setup_journal_service_acl.ps1:12-16, 42-45；`DEPLOY-UNKNOWN`（真实账户） |
| A5 | Windows SID ↔ executor_id 映射？ | **强制单值**：一个 SID 只能映射唯一 executor_id，配置加载时拒绝基数 ≠ 1；SID 为唯一主键，account 名称不得覆盖 SID 结果（§1.3） | `SRC` journal_service_config.py:55, 121-133；`DEPLOY-UNKNOWN` |
| A6 | ACL 如何阻止跨 Executor 访问 Journal？ | Service 账户 + SYSTEM + Administrators 保留权限，Executor 账户显式 DENY；**是否已执行并生效未知** | `SRC` ps1:50-61；`DEPLOY-UNKNOWN` |
| A7 | Journal Service 重启 / Executor 重启 / DB 恢复时身份与密钥一致性？ | 配置由 ADMIN 部署时固定、进程生命周期内不可变；重启从同一配置重建；DB 恢复须配套同名配置 | `SRC` journal_service_config.py:11-19；`DEPLOY-UNKNOWN`（恢复流程） |

### 1.3 OS 映射基数比较与推荐（R1 收紧为代码强制）
| 方案 | 描述 | 评价 | 证据 |
| --- | --- | --- | --- |
| 单值映射 | 一个 OS 身份 → 唯一 executor_id | **强制（A2-1 安全前提）**：claim 选择余地为零，冒充面最小；`authorize()` 的 `claimed_executor_id not in allowed` 检查退化为严格相等 | `DESIGN-OPTION`；`SRC` identity.py:314-317 |
| 一对多白名单 | 一个 OS 身份 → 多个 executor_id | **禁止**：调用者可任选 executor_id 冒充。**配置加载必须拒绝**，不接受"部署约定"作为替代（R1 改动：原"受限例外"取消） | `SRC` config.py:55 允许 frozenset；`ARCH` |
| 多 Executor 共用账户 | 多 Executor 同一 OS 账户 | **拒绝作为基线**：OS 身份无法区分调用者，`authorize()` 的 executor_id 退化为可任意选择的 claim | `ARCH`；`DEPLOY-UNKNOWN`（是否真实存在） |

> **不得误写**：配置生成器当前只产出单元素列表（`scripts/create_journal_service_config.py:87`），这是**生成器形状**，不是运行时约束——当前 `ServiceConfig` 明确接受 `frozenset[str]` 多值（config.py:55, 132），且 `authorize()` 只做 `claimed in allowed` 成员检查（identity.py:314）、`authorize_read()` 只查映射有键（:325-333），均不校验基数。
> **R1 强制契约**：A2-1 的安全性依赖单值映射，因此**配置加载时（`ServiceConfig.from_dict`）必须对每个 OS 身份的 executor_id 集合强制 `len == 1`**，基数 ≠ 1 的配置一律拒绝加载、拒绝启动；不得仅靠生成器形状或部署人员记忆。此项为**代码级强制**，不是部署契约（呼应 §7.6）。
> **SID 主键规则（R1）**：以 Windows SID 作为**主要且唯一**身份键；`authorize()`/`authorize_read()` 必须使用同一解析规则——**先按 SID 解析**，SID 命中即确定 executor_id，不得再由 account 名称解析出不同结果覆盖；account 名称查找仅在 SID 查找路径明确缺失且配置显式声明时作为回退，且回退结果同样必须单值。禁止出现"SID 与 account 指向不同 executor_id"的配置（此类配置加载即拒绝，见 §2.5）。

### 1.4 推荐理由
单值映射把"OS 身份认证"与"executor_id 归属授权"串成一条确定链：OS 认证确定唯一 SID → 映射确定唯一 executor_id → 与已签名 INTENT.executor_id 严格相等。**不依赖**客户端 claim 的可信度（claim 仅作一致性核对），**不引入**票据等新信任根。多 Agent 场景通过"多 Executor 各一实例"支持，不靠"一个账户承载多个 executor_id"。**请求体中的 `executor_id` 只能用于一致性核对，不能作为可信身份来源**（R1 明确）。

### 1.5 仍为 DEPLOY-UNKNOWN 的事实与影响
真实 OS 账户分配、SID 映射是否单值、ACL 是否实际执行、DB 恢复流程——仓库无法确定（`.gitignore` 排除配置文件）。影响：R-A2 的"当前调用者"锚点实现虽可按 A2-1 冻结，但**上线前必须由部署方书面确认 A4/A5/A6/A7**，否则单值映射的安全前提不成立。此项不阻塞设计冻结，阻塞真实部署验收。**注意区分**：单值约束本身由代码强制（§1.3），此处 DEPLOY-UNKNOWN 指的是"真实生产配置能否满足单值且各实例路径独立"的部署事实，二者不冲突。

---

## 2. R-A2：恢复调用者身份绑定（任务 B）

### 2.1 当前实现的身份来源与授权缺口
- **身份来源**：Service 端 `identity_from_pipe_client_pid`（`SRC` :171-208）或 impersonation（:211-243）从 OS 取得调用者 SID/account（`via=WIN32_PIPE_CLIENT_PID` / `WIN32_NAMED_PIPE_IMPERSONATION`）；IPC 连接在 :599-601 即调用 `authorize_read`（`SRC` journal_ipc.py:595-603）。请求体的 `executor_id` 只是 **claim**（`SRC` journal_identity.py:1-14 文档）。
- **写入侧授权链完整**：`_append_intent`/`_append_result` 都 `authorize(caller, claimed_exec)` → 比对 envelope.executor_id → RESULT 侧再比对已签名 INTENT.executor_id → `public_key_for` 验签（`SRC` journal_service.py:154-216）。
- **读取/恢复侧缺口**：`_get_entry`/`_get_entries_from`/`_get_checkpoint`/`_get_head`/`_verify_integrity` 一律只 `authorize_read`（`SRC` :272-332），不绑定 executor_id、不按 operation 过滤。三路径恢复均不比较当前进程身份（`SRC` journal_backed_executor.py:314-367, :679, :975-1008）。

### 2.2 方案比较
| 方案 | 机制 | 优点 | 代价/风险 | 结论 |
| --- | --- | --- | --- | --- |
| **A2-1** OS 身份→单值 executor_id | 恢复写入前由 Service 与 Executor 双层比较 OS 映射出的唯一 executor_id 与已签名 INTENT.executor_id | 无新信任根；claim 不可选；与写入侧同构 | 需部署冻结单值映射（`DEPLOY-UNKNOWN`） | **推荐** |
| A2-2 可信进程/实例身份绑定 + 票据 | 引入进程票据/实例 ID；Service 验票据 | 可支持同账户多实例、跨节点 | 无可信票据颁发基础设施；扩大信任根；当前 OS 身份已足够；复杂度高 | 拒绝当前实现，`DESIGN-OPTION` 保留 |
| 认证会话票据（可选增强） | 连接级会话票据携带 executor_id | 减少重复 claim | 除非 A2-1 单值前提被打破，否则无必要 | 不引入 |

### 2.3 R-A2 冻结契约要点
1. **两层都做**：Service 层在读取 RESULT 前，用 `authorize_read` 得到的 OS 身份解析出唯一 executor_id，与已签名 INTENT.executor_id 比对（`caller_executor_id != intent_executor_id` → `READ_FORBIDDEN`）；Executor 层在执行恢复写入前，用本进程 OS 身份映射的 executor_id 再比对一次（机制见 §2.5）。**双层不可互相替代**：Service 层防越权读取，Executor 层防"读得到但错写"。
2. **授权范围分级**（回答任务包问题 5）：
   - `get_entry` / `get_entries_from`：需"能读指定 operation 的 RESULT/INTENT"，**必须** operation 级归属过滤（§2.4、§5.5）。
   - `get_checkpoint` / `get_head` / `verify_integrity`：全链元数据，只读 digest 不读业务 payload，可保持"已映射身份可读"，但**不得**据此推断读取者有权恢复业务结果。
3. **共享 OS 身份**：A2-1 下**代码强制拒绝**多值映射（§1.3）；R1 取消原"多值白名单受限例外"。若 `DEPLOY-UNKNOWN` 确认生产确有多 Executor 共用账户，必须升级到 A2-2 或按实例隔离，否则 claim 可被用于冒充。
4. **重启恢复**：身份映射与授权规则来自 ADMIN 固定的 ServiceConfig，进程重启不重新协商（`SRC` config.py:11-19）；R-A2 实现须拒绝任何运行时改映射的接口。
5. **claim 不是信任源（R1 明确）**：请求体/`CallerIdentity` 携带的 `executor_id`（`claimed_executor_id`）**仅用于一致性核对**，不得作为身份解析结果；可信 executor_id 只能来自"OS SID → 单值映射"。`authorize()`/`authorize_read()` 必须使用同一解析规则（SID 主键，§1.3），Service 与 Executor 两侧解析结果必须一致，否则 fail closed。

### 2.4 四类机制严格区分（不可互相替代）
| 机制 | 回答的问题 | 当前是否具备 | 本阶段结论 |
| --- | --- | --- | --- |
| OS 身份认证（Service 侧 Named Pipe 客户端） | 调用 Journal Service 的是谁 | `SRC` 具备（client token SID，`WIN32_PIPE_CLIENT_PID` / IMPERSONATION） | 保留，作为 Service 层锚点 |
| OS 身份认证（Executor 进程自身） | Executor 本地进程是谁 | **缺失**（`SRC` `JournalBackedExecutor.__init__` :663-688 无身份/本地映射参数） | TODO：R-A2 补齐（§2.5） |
| executor_id 归属授权 | 该身份有权操作哪个 executor | **读取侧缺失**（`SRC` authorize_read） | TODO：R-A2 补齐 |
| Entry 签名验证 | Journal 记录未被篡改 | `SRC` 具备（服务端验签） | 保留，不替代身份 |
| Receipt 签名验证 | 结果由 Executor 签署 | `SRC` 具备（单一公钥） | 保留，不替代身份 |

> **四类来源严格区分（R1）**：① Service 取得的 **Named Pipe 客户端 OS 身份**（`journal_identity.py:171-243`）——回答"谁在连 Service"；② **Executor 进程自身的 OS 身份**——回答"本地执行恢复的是谁"，来源不同、不可互相代入；③ **Journal Entry 签名验证**——回答"记录是否被篡改"，服务端密钥域；④ **Executor Receipt 签名验证**——回答"结果是否由 Executor 签署"，客户端密钥域。任何一类都不能替代另一类；尤其不得用 Entry 签名覆盖的 `executor_id` 当作"当前进程身份已验证"的证据（§4.3-2）。

### 2.5 Executor 进程本地身份绑定机制（任务 2，R1 新增）
当前 `JournalBackedExecutor.__init__`（:663-688）**没有**调用者身份或本地身份映射参数，`execute_with_journal()`（:934 起）**没有**可信身份输入；恢复路径用 `entry.get("executor_id")`（已签名）与单一注入 `_pubkey`（:679）验签，**不比较当前进程身份**（:314-367, :679, :975-1008）。R-A2 的 Executor 层双重检查必须按下列机制补齐，**不引入 A2-2 票据、不扩大信任根**：

1. **获取进程真实 OS 身份**：Executor 启动时从操作系统取得**本进程**的真实 OS 身份（Windows token SID），使用与 Service 侧相同的 OS-backed 获取语义；**不接受请求参数提供的身份**。取不到（非 OS-backed / 模拟身份）→ `OS_IDENTITY_UNAVAILABLE` fail closed。
2. **可信本地配置绑定**：由**部署方 ADMIN** 提供可信本地配置（进程启动注入，与 Service 的 `os_identity_to_executor_ids` 属同一信任域、内容寻址绑定），把该 SID 解析为**唯一** executor_id；SID 为主键（§1.3），基数 ≠ 1 或映射不存在 → `NO_EXECUTOR_MAPPING`/配置加载拒绝 fail closed。该配置**不可由普通请求参数覆盖**，进程内不可变。
3. **禁止运行时覆盖**：请求体中的 `executor_id` 只能用于一致性核对；任何"以请求 executor_id 替换本地解析结果"的路径都是实现缺陷。
4. **与已签名 INTENT 比对**：将本地解析出的 executor_id 与**已签名 INTENT.executor_id**（由 `journal.py` entry_digest + entry_signature 覆盖，:317-345）严格相等比较；不等 → `CALLER_INTENT_MISMATCH` fail closed（在 Dispatch / INTENT append / 本地状态写入之前）。
5. **失败即关闭**：身份无法获取、映射不存在、多值、与 INTENT 不符，全部 fail closed——**不 Dispatch、不签 Receipt、不追加 RESULT、不推进游标、不写本地状态**。
6. **Service/Executor 解析一致**：两侧使用同一 SID 主键规则与同一内容寻址配置摘要；解析结果或摘要不一致 → `TRUST_CONFIG_MISMATCH` fail closed（§4.3-5、§6.3）。
> 边界：以上为设计契约（`TODO`），本阶段不修改 `JournalBackedExecutor` 构造签名或任何生产代码；实测与多账户验证属后续实现/验收阶段。

---

## 3. R-B：ExecutionStore 归属（任务 C）

### 3.1 当前实现
- `executions` 表：`operation_id TEXT PRIMARY KEY, binding_digest, binding_json, state, result_json, error_text, receipt_json, created_at, completed_at`——**无 executor_id**（`SRC` execution_store.py:31-35）。
- `e1c_status` 表：`operation_id PK, binding_digest, result_json, receipt_json, last_applied_seq, last_checkpoint_digest`——**无 executor_id**（`SRC` journal_backed_executor.py:117-121）。
- 幂等键：`executions` 主键 `(operation_id)`，`e1c_status` 主键 `(operation_id)`；`e1c_meta` 全局游标 k/v（`SRC` :122）。四字段核对只比 operation_id/binding_digest/result/receipt（`SRC` :715-745），只证明**内容一致**，不证明归属。
- `E1CLocalState` 被强制与 `ExecutionStore` 同库（:669-678），共享文件即共享作用域。
- `restore_completed()` 方法仍在 Store API（execution_store.py:193-223），但 C2-C1/C2-C2 恢复编排层**不调用**它补写缺失行（`SRC` :710-714, :993-996）；Store missing 一律 fail closed。

### 3.2 方案比较
| 方案 | 机制 | 评价 | 结论 |
| --- | --- | --- | --- |
| B-1 持久化 executor_id | 只加字段，代码不强制 | 字段可被写入任意值，若查询不带归属约束则形同虚设 | 不完整 |
| B-2 纯部署隔离 | 只靠独立 Store 文件与一一绑定 | 文件路径/目录名非可信归属证明；同库场景无法区分；调用方传入值不可信 | **拒绝作为唯一保证** |
| **B-3 持久化 + 部署隔离** | executor_id 字段写入两表，所有查询/更新/恢复/幂等检查带归属约束，同时保留独立 Store 文件 | 代码保证 + 部署纵深；可检测误配/污染 | **推荐** |

### 3.3 R-B 冻结契约要点
1. **归属字段落点**：`executions` 与 `e1c_status` **两表都加** `executor_id TEXT NOT NULL`。理由：路径 A 的本地命中依据是 `e1c_status`，路径 B/C 的 Store 核对依据是 `executions`；只加一表会在另一路径留下归属盲区（`ARCH`）。
2. **归属值来源**：写入时由**服务端已认证的 executor_id**（R-A2 映射结果）固化，不接受调用方参数、不从文件路径/目录名推断（`DESIGN-OPTION` → TODO）。字段应在 INTENT/dispatch 前随 binding 一起确定。
3. **全接口携带归属约束**：`get_receipt`/`load_full_record`/`restore_completed`/`execute_once`/`save_receipt`/`get_status`/`put_status`/`set_sync`/`_reconcile_*` 全部以 `(operation_id, executor_id)` 联合定位；WHERE 缺 executor_id 视为实现缺陷（TODO）。`e1c_meta` 全局游标按实例独立库隔离，不加 executor_id（每实例一库）。
4. **operation_id 跨 Executor 冲突**：M2 独立库下物理隔离，不冲突；但加归属字段后，`operation_id` 相同而 executor_id 不同的行在同一库（迁移/误配场景）应被识别为冲突 fail closed（`EXECUTOR_OWNERSHIP_CONFLICT`），不得静默覆盖。
5. **历史迁移**：旧行无 executor_id → 由部署方按"该库唯一归属的 executor_id"回填（可信来源是部署配置，非行内容）；**无法确定归属的历史行 fail closed**（`LEGACY_OWNERSHIP_UNKNOWN`），不自动推断、不删除、不改写（`DESIGN-OPTION`）。
6. **保留 fail-closed**：Store 行缺失、字段缺失、内容不一致 → fail closed；**不 INSERT、不 `restore_completed`、不 Dispatch、不重签、不推进游标**（`SRC` 现状，继续冻结）。

---

## 4. R-C：公钥注册、轮换与历史验证（任务 D）

### 4.0 凭证类型与 Receipt V4 版本演进契约（R2 新增，任务 A）

**四类对象不得混淆（`SRC`）**：① Executor Execution Receipt（`execution_receipts.py`，R-C 的改造对象）；② D11 Transition Receipt（`e1_receipts.py`，Coordinator 签发，9+2 字段）；③ Allocation Receipt（`allocation_receipts.py`，Coordinator 信任域）；④ Journal Entry 签名（`journal.py`）。**尤其不得用 `e1_receipts.py` 的字段集证明 Executor Receipt 结构。**

**当前 Executor Receipt 版本事实（`SRC` execution_receipts.py:11-22, journal_receipt_validator.py:159-169）**：
- V1 = 16 字段（`receipt_version`/`executor_id`/`coordinator_id`/`global_budget_id`/`gateway_id`/`lease_id`/`operation_id`/`binding_digest`/`budget_receipt_digest`/`tool_name`/`tool_schema_hash`/`arguments_digest`/`status`/`result_digest`/`result`/`completed_at`）；
- V2 = V1 + `executor_authorization_digest`；V3 = V2 + `allocation_receipt_digest`；
- 验证器**只接受 v2/v3**（v1 在 `validate_result_receipt` 路径被 `RECEIPT_VERSION_UNSUPPORTED` 拒绝），精确字段集 `set(payload)==RECEIPT_FIELDS_Vn`，多一个字段即 `RECEIPT_FIELDS` 拒绝；V2→envelope v1、V3→envelope v2（`SRC` :180-185）。

**V4 冻结契约（`TODO`——待实现，当前源码不存在 V4、`executor_key_id` 或按 key_id 选公钥逻辑）**：
1. **新增 V4 Receipt**：`RECEIPT_FIELDS_V4 = RECEIPT_FIELDS_V3 | {"executor_key_id"}`。V4 保留 V3 全部字段并**仅新增** `executor_key_id`；精确字段集校验（多/少字段均 fail closed）。
2. **签名覆盖**：`executor_key_id` 必须在 `payload` 内并参与 `sign_execution_receipt` 的 `canonical_json_bytes(payload)` 签名（`SRC` execution_receipts.py:46-48 的既有签名语义扩展到 V4）；**禁止**只把 key_id 放入未签名外层 envelope——那样 key_id 可被替换而签名仍有效。
3. **验证绑定**：验证器按 `(executor_id, executor_key_id)` 从客户端可信注册表选公钥；同时核对 `receipt.executor_id == intent_executor_id`（既有 `EXECUTOR_ID_MISMATCH`，validator:199-200）与 `(executor_id, key_id)` 注册项存在且状态允许（§4.3）。未知 key_id（`EXECUTOR_KEY_ID_UNKNOWN`）、字段缺失/多余（`RECEIPT_FIELDS`）、未知版本（`RECEIPT_VERSION_UNSUPPORTED`）全部 fail closed。
4. **新签发统一 V4**：R-C 实现后所有新 Receipt 使用 V4 并显式携带 `executor_key_id`；envelope 配对规则：V4 继续沿用 V3 的 envelope v2（承载 Allocation evidence）——具体 envelope 版本是否升 v3 由实现任务包定，但**不得**在未定义前放宽既有配对校验。

**历史 V1/V2/V3 兼容（`TODO`，均为设计契约）**：
5. 历史 Receipt **不含** `executor_key_id`，**不得伪造或补写签名字段**（补写会破坏原签名）；不得以"缺 key_id"为由把 V1/V2/V3 当作 V4 验证。
6. 历史 Receipt 通过**部署方可信历史公钥绑定配置**验证：绑定须显式给出 `executor_id`、公钥、适用 `receipt_version`（V1/V2/V3）与保留/归档策略；无绑定或无法确认历史公钥 → fail closed（`EXECUTOR_KEY_MISSING_HISTORY`）。**禁止**用当前 Active 公钥盲目验证所有历史版本。
7. 注意历史差异：`validate_result_receipt` 当前**只接受 v2/v3**（v1 拒）；若部署方确需恢复 v1 Receipt，须在实现任务包中单独定义 v1 的历史绑定与 envelope 配对，**不得**默认打开 v1 路径。
8. 正常轮换（Active→Retired）按历史绑定继续验证；Compromised/Revoked 默认拒绝该密钥签署的 Receipt（含历史），见 §4.3-3/§4.4。若未来要支持"按可信签署时间区分撤销前后"，**必须先引入可信时间或单调签署序号机制**，不得从客户端时间、`completed_at` 自报字段或本地文件时间推断。

**版本迁移边界（`TODO`）**：新旧验证路径并存（V4 与历史 V1/V2/V3 各自绑定）；新签发统一 V4；历史 Receipt 只按历史可信绑定验证，**不迁移、不重签、不改变原始签名语义**；验证失败不触发重签、不重新执行、不自动补写（与 §3.3-6、§5.3 fail-closed 一致）。> 本小节全部为**待实现设计契约**，当前代码不支持 V4；实现任务包须逐项对照源码验收，不得声称已支持。

### 4.1 当前实现的信任边界
- 服务端注册表：`executor_public_keys: Mapping[executor_id, Ed25519PublicKey]`，部署时 ADMIN 固定，进程内无运行时改密接口（`SRC` config.py:11-19, 134-152, 234-239）；**单一公钥、无 key_id、无历史、无轮换**。
- Entry 签名：`journal_signing_key_b64`（服务端签名密钥）→ `entry_signature`，服务端 `entries_from`/`find_signed_entry` 返回前验证（`SRC` journal.py:52-54, journal_service.py:279, 319）。
- Receipt 签名：executor 私钥 → `validate_result_receipt` 用注入的单一 `executor_public_key` 验证（`SRC` validator.py:208-221）；客户端 `recover_result_from_entry` 用单一 `_pubkey`（`SRC` :679, :891-895, :988-992）。
- Allocation trust snapshot：有 key_id 层与内容寻址绑定（`SRC` config.py:154-205, allocation_snapshot.py），但那是 **Coordinator Receipt 信任**，与 Executor Receipt 公钥**不同域、不同用途**，不得混用（`ARCH`）。

### 4.2 方案比较
| 方案 | 机制 | 优点 | 代价/风险 | 结论 |
| --- | --- | --- | --- | --- |
| **C-1** Executor 客户端可信注册表 | 客户端持 executor_id + key_id → 公钥（含历史/撤销），与 Service 注册表内容寻址绑定 | 客户端可独立验签；key_id 支撑轮换与历史 | 注册表须可信分发与配置一致检测 | **推荐** |
| C-2 Service 代验并返回已验证结果 | 客户端不验签，信任 Service 返回的"已验证" | 客户端轻 | 客户端丧失独立验签；Service 成单一信任根；与"客户端恢复"目标冲突 | 拒绝作为基线 |
| C-3 双方各持可验证密钥注册信息 | 双方法注册表均带可验证摘要/Merkle 承诺 | 一致性可证 | 复杂度最高 | 作为 C-1 强化演进保留 |

### 4.3 R-C 冻结契约要点
1. **谁登记/授权/分发**：ADMIN 在部署时登记 → 部署配置签名或内容寻址绑定 → Service 与 Executor 各自加载；客户端不得自行上传/替换公钥（`SRC` 现状 + `DESIGN-OPTION`）。
2. **key_id 进入签名对象与可信配置**：仅 **V4** Receipt payload 增 `executor_key_id`（**签名覆盖**）并按 `(executor_id, executor_key_id)` 选公钥；历史 V1/V2/V3 不含该字段，走 §4.0-5/6 的历史绑定配置（**不伪造、不补写**）。注册表按 `(executor_id, key_id) → {public_key, status, key_id}` 索引。注意与既有 Allocation `coordinator_key_id`（validator.py:114-128）区分——两者是不同域。V4 精确字段集与失败码见 §4.0（`TODO`）。
3. **密钥状态机（R1 新增，消除轮换/撤销语义冲突）**：三态互斥，`status` 由 ADMIN 显式登记并纳入内容寻址配置：
   | 状态 | 签发新 Receipt | 验证历史 Receipt | 说明 |
   | --- | --- | --- | --- |
   | `Active` | 允许 | 允许 | 当前在用密钥，唯一允许签发新 Receipt 的状态 |
   | `Retired` | **禁止** | **允许** | 正常轮换后的旧密钥；继续验证其签署的历史 Receipt，直到保留期/归档期届满 |
   | `Compromised`/`Revoked` | **禁止** | **见 §4.4 保守策略** | 泄露/撤销属安全事件，不等同于正常轮换；不得静默当作 `Retired` |
   - **正常轮换**：`Active → Retired`（旧 key 停止签发、继续验历史），新 key 置 `Active`。轮换**不得**导致历史 Receipt 失效——这是 C-1 可用性的硬要求。
   - **泄露撤销**：`Active`/`Retired → Compromised|Revoked`，附带生效边界（`revoked_at` 或部署方撤销公告编号），但**不据此自动判定历史 Receipt 可信与否**（见 §4.4）。
4. **历史 Receipt 保留期与归档责任（R1 新增）**：旧公钥（`Retired`）保留期限由 ADMIN 登记为**明确的归档期**（例如"覆盖最后一条 Receipt 完成归档后 N 天"或"按部署审计保留策略"），不再使用"直到 Receipt 过期"这类未定义表述——当前 Executor Execution Receipt 的 V1/V2/V3 精确字段集合（`execution_receipts.py:11-22`）**不含可信签署时间、单调签署序号或有效期字段**；`completed_at` 虽在字段集中，但它是 Executor **自报整数**（`execution_receipts.py:85-86` 仅做整数类型校验；`journal_receipt_validator.py:142-229` 的验证流程在 `:209` 复用该校验），**不是可信签署时间**，不能据此判断 Receipt 是否在密钥撤销之前签署。因此无法据凭证本身判断"过期"或撤销前后。归档期仍由部署方 ADMIN 配置与审计策略冻结（`DEPLOY-UNKNOWN`），到期后旧 key 方可从热注册表移出（移出前需确认无待恢复历史 Receipt，否则 fail closed）。
5. **异常 fail closed**：未知 key_id（`EXECUTOR_KEY_ID_UNKNOWN`）、`Revoked`/`Compromised` key（按 §4.4）、缺失历史 key 或历史 key 已移出（`EXECUTOR_KEY_MISSING_HISTORY`）、Service/Executor 注册表指纹不一致（`TRUST_CONFIG_MISMATCH`）全部拒绝恢复（`TODO`）。
6. **配置一致检测**：双方注册表计算内容寻址摘要（可复用 `canonical_digest` 思路），启动时/恢复前比对；不一致 fail closed（`ARCH`）。
7. **两把密钥不可混淆**：Journal Entry 签名密钥（服务端）与 Executor Receipt 签名密钥在配置、域、验证位置三处分离，R-C 只改 Receipt 侧（`SRC` journal.py:52-54 vs validator.py:208-221）。

### 4.4 撤销前后签署时间不可判定时的保守策略（R1 新增）
> **R2 勘误**：D2-R1 曾误引 `e1_receipts.py:44-58`（那是 D11 Transition Receipt）论证 Executor Receipt 无时间戳；正确源码为 `execution_receipts.py:11-22`：V1/V2/V3 字段集中的 `completed_at` 是 Executor **自报整数**（execution_receipts.py:85-86 只校验类型），非可信签署时间，且无单调签署序号/有效期字段。结论（无可信签署时间）不变，但证据来源更正。

Executor Execution Receipt 字段集（`execution_receipts.py:11-22`）**不含可信签署时间、单调签署序号或有效期**（`completed_at` 自报）；签名仅证明"某 key 签过该 payload"，不能证明"签署发生在撤销之前"。因此**不得**假设可据凭证准确判断撤销前后。采用保守策略（二选一，由 ADMIN 在部署配置中冻结，默认取 (a)）：

- **(a) 撤销即拒验（默认，代价：历史 Receipt 恢复失败）**：`Compromised`/`Revoked` key 对**所有**其签署的 Receipt 一律拒绝恢复（`EXECUTOR_KEY_REVOKED`）。代价是被撤销 key 归档期内所有历史 Receipt 无法恢复，需 ADMIN 走人工重建/审计流程来处置（如重新签发独立凭证，属部署域而非本设计）。安全性优先，避免"泄露后伪造的历史 Receipt"被当作撤销前合法凭证接受。
- **(b) 带外证明例外（可选，需额外信任证据）**：仅当部署方能提供**独立于 Receipt 的可信时间/序号证据**（如 Journal 中该 RESULT Entry 的已签名 seq + checkpoint，且撤销生效边界在配置中明确）时，才允许验证撤销前 Receipt；证据缺失或边界不清一律回退到 (a)。**不得**仅凭 Receipt 自述字段或 `coordinator_key_id` 判定。

> 结论：正常轮换（Retired）保护历史 Receipt 可用性；泄露撤销（Revoked/Compromised）以安全为先、默认拒验全部历史 Receipt。二者语义分离，不得混为一谈。密钥丢失（私钥不可 recover）时同样 fail closed——无法签发新 Receipt 且若历史 key 亦缺失则历史 Receipt 无法验证。

---

## 5. 三条恢复路径统一检查点（任务 E）

### 5.1 统一检查表
检查链：`调用者身份 → executor_id → INTENT 归属 → Entry 验签 → Receipt 验签 → Store 归属 → 本地状态写入`

| 检查 | 路径 A 幂等命中 | 路径 B Journal RESULT 恢复 | 路径 C Replay |
| --- | --- | --- | --- |
| ① 调用者身份（OS token） | 必须（当前**缺失**，:967 直接返回） | 必须（当前缺失） | 必须（当前缺失） |
| ② caller executor_id == INTENT.executor_id | 必须（当前缺失） | 必须（当前缺失；现用 entry 自述） | 必须（当前缺失） |
| ③ INTENT 归属（已签名 executor_id） | 必须 | 必须 | 必须（逐条） |
| ④ Entry 验签 | 已由服务端在进入编排前完成（`SRC` verify_integrity :948） | 已由服务端 `get_entry` 返回前完成（`SRC` :279） | 服务端 `get_entries_from` 逐条验签（`SRC` :319） |
| ⑤ Receipt 验签 | **必须（R1 改动：不再省略，每次重新验证）** | 必须（`recover_result_from_entry`） | 必须（逐条 :891-895） |
| ⑥ Store 归属（B-3 字段） | 必须（四字段核对 :975，加归属） | 必须（:993，加归属） | 必须（逐条 :902，加归属） |
| ⑦ 本地状态写入 | 不写（直接返回） | 写 E1CLocalState（`put_status`） | 写状态 + 游标，失败整事务回滚 |

### 5.2 三条路径必须完全相同（R1：无验签例外）
- **全部七项完全相同（不可省略）**：①②③④⑤⑥⑦——身份、归属、INTENT 归属、Entry 验签、Receipt 验签、Store 归属、本地状态语义。**不因路径 A 已有本地记录而跳过任何一项**。
- **④ Entry 验签**：三条路径都由服务端在进入编排前完成，Executor 不重复验；但路径 A 进入编排时仍执行 `verify_integrity`（:948），实际已覆盖。
- **⑤ Receipt 验签（R1 修正）**：路径 A **必须本次重新验证 Receipt**；原"允许省略"条款整体撤销（理由见 §5.3）。

### 5.3 路径 A 必须每次重新验证 Receipt（R1 修正，原省略条件撤销）
路径 A 当前 `:967-979` 命中即返回本地 receipt、**不做本次 Receipt 验签**。审查意见任务 6 要求重新检查该 Receipt 的可信来源，结论：**省略验签无法被证明安全，改为每次重新验证**，不为了减少一次签名验证而扩大信任假设。理由（逐条对应审查问题）：

1. **首次生成 Receipt 是否经过可信验证**：首次正常执行（路径 B/C）生成的 Receipt 经 `validate_result_receipt` 验签（`SRC` validator.py:208-221），但这是**写入时刻**的验证，不保证本地持久化副本随后未被篡改。
2. **本地持久化 Receipt 可能被外部篡改**：receipt 存于 `e1c_status`/`executions` 的 `receipt_json` 列（§3.1），同库文件可被有文件访问权限的进程改写；`dict(local["receipt"])`（:979）直接返回该副本，无签名复核。
3. **四字段核对不足以保护 Receipt**：四字段核对只比 `operation_id`/`binding_digest`/`result`/`receipt` 的**内容一致**（:715-745），证明"两视图一致"而非"receipt 签名有效"；篡改后的同一 receipt 副本在两视图中一致仍可通过，故不能替代验签。
4. **key_id 与撤销状态影响短路**：本地 receipt 的 key_id 可能已被 `Revoked`/`Compromised`（§4.3/§4.4），或已超出归档期；不重新验签就无法在短路返回前检查密钥生命周期状态。

**冻结行为**：路径 A 在 `:967` 命中、完成 ①②③⑥ 后，**必须**执行 `validate_result_receipt` 等价验签，**按 Receipt 版本选择公钥路径（R2 细化，与 §4.0 一致）**：V4 用其签名覆盖的 `executor_key_id` 从客户端注册表选公钥；历史 V1/V2/V3 用部署方历史公钥绑定（按 executor_id + 版本 + 公钥）选公钥，**不得**假设历史 Receipt 自带 key_id。检查 key 状态（未知/撤销/缺失历史 → `EXECUTOR_KEY_ID_UNKNOWN`/`EXECUTOR_KEY_REVOKED`/`EXECUTOR_KEY_MISSING_HISTORY` fail closed），验签通过方可 `return dict(local["receipt"])`。**任何失败不得短路**——转入路径 B 重新取 Journal RESULT 验签或 fail closed。路径 A 与其他两条路径的 Receipt 验签**无差别**，不再有任何"可省略"分支。
> 边界：本阶段只冻结契约、不修改代码；当前代码确实跳过验签（:979），属实现阶段必须补齐项。验收以"路径 A 每次重新验签且失败不短路"为准。

### 5.4 插入检查点的位置（契约）
- **Service 层**：`_get_entry`/`_get_entries_from` 在 `authorize_read` 后、返回 entry 前，加入"caller executor_id == 目标 operation 已签名 INTENT.executor_id"检查（`READ_FORBIDDEN`）；`get_checkpoint`/`get_head`/`verify_integrity` 保持元数据可读但标注"不构成业务恢复授权"。读取侧归属约束细则见 §5.5。
- **Executor 层**：`execute_with_journal` 在 `:934` derive_request_identity 之后、`:944` `write_transaction` 内的三路径分派之前，一次性做本进程身份（§2.5）→ executor_id → 与 pending/INTENT 归属比对；路径 A 在 `:967` 命中前、路径 B 在 `:986` 取 entry 前、Replay 在 `_replay_behind` 每条 RESULT 前复用同一检查函数。

### 5.5 读取侧归属约束（任务 5，R1 新增）
当前读取接口只做 `authorize_read`（`_get_entry`/`_get_entries_from`/`_get_checkpoint`/`_get_head`/`_verify_integrity`，`journal_service.py:272-332`），**无 operation 级过滤**。R-A2 须补齐以下读取侧归属约束：

1. **`get_entry(RESULT)` 关联已签名 INTENT**：返回 RESULT 前，按该 `operation_id` 找到已签名 INTENT Entry（`journal.py:_executor_id_from_signed_intent`，:328/401-436），取其中 `executor_id` 作为归属；只有 caller 的 SID 映射 executor_id 与之相等才返回，否则 `READ_FORBIDDEN`。注意：RESULT 的 `executor_id` 字段本身继承自 INTENT（:317-330），仍须显式比较，不能因"已签名"就跳过调用者归属检查。
2. **`get_entries_from()` 逐条归属（R2 收紧）**：该方法按**序号区间**读取（`journal.py:entries_from:497-518`，非按 operation_id 查询——全表加载、逐条 `_verify_entry` 验签、按 signed seq 过滤/排序），返回一段连续 seq 的 Entry。R-A2 须对**每一条** Entry 解析其 `executor_id`（由已签名 entry_json 覆盖）并与 caller executor_id 比较。**M2 冻结契约（R2）**：读取结果中出现**任何不属于当前 Executor 的业务 Entry → 整次读取 fail closed**（`READ_FORBIDDEN`/`EXECUTOR_OWNERSHIP_CONFLICT`），**不得静默过滤后把不连续的 Entry 子集交给当前 `_replay_behind()`**，**不得跳过异属 Entry 后继续推进本地游标**。`get_entries_from` 的逐条验签与全局链验证须在**业务 payload 返回给调用者之前**完成，归属检查同一位置。> R1 曾写"可对整段 fail closed 或仅返回过滤后子集"——R2 删除"返回过滤后子集"选项：当前 `_replay_behind` 要求全局 seq 连续（§5.6），过滤后子集会直接触发 `replay seq discontinuity` fail closed，故该选项在当前 Replay 协议下不可行。
3. **不破坏全局链完整性验证**：归属检查**不得**修改或绕过 `entries_from`/`verify_integrity` 的全局链验证——验证仍须覆盖**全部** Entry（seq/prev_digest/signature/checkpoint/INTENT-before-RESULT，`journal.py:verify_integrity:572`），**不得删除其他 Executor Entry 或改变全局 Journal 完整性验证语义**；归属只在"返回给调用者/应用业务"这一步做判定。
4. **M2 独立 Journal（当前基线）vs 未来共享 Journal 分别说明**：
   - **M2**：每 Executor 独立 Journal Service/DB，正常拓扑下 `get_entries_from` 只返回本 Executor 的 Entry；一旦出现异属 Entry 属**异常/污染信号**，按第 2 点整次 fail closed。**M2 独立 Journal 是部署隔离假设，不等于共享 Journal 已实现安全隔离**（`DEPLOY-UNKNOWN`，ACL/隔离未实测）。
   - **未来共享 Journal（M3-A/M5 研究方向，D1-R1 保留，未实现）**：见 §5.6，所有候选标的 `DESIGN-OPTION`，不得写成已实现。
> 边界：以上为读取侧设计契约（`TODO`）；本阶段不修改 `journal_service.py`/`journal.py`，不运行测试。

### 5.6 Replay 全局序列连续性与共享 Journal 兼容边界（R2 新增，任务 B）

**现有 Replay 控制流事实（`SRC` journal_backed_executor.py:848-921）**：`_replay_behind()` 从 `local_seq+1` 取 `get_entries_from`，对每条 Entry 强制：① `seq == expected_seq`（:868 连续，否则 `E1CStateDiverged`）；② `prev_digest` 与前一条 `entry_digest`/基线 checkpoint 链接（:863, :870-871）；③ 每 seq 的 checkpoint `journal_head_digest == entry_digest`（:872-874）；④ INTENT-before-RESULT（经权威 `get_entry(INTENT)` 核对，:883-885）；⑤ 每条 RESULT 验签 + Store 核对（:891-905），失败整事务回滚；⑥ 推进游标到 head 前校验 `expected_seq-1 == head_seq`（:916-920）。`get_entries_from`（journal.py:497-518）按 signed seq 全表验签后过滤。`get_entry`（journal_service.py:272-282）服务端 `find_signed_entry` 返回前验签（`SRC` :279）。

**M2 冻结契约（R2）**：① 异属 Entry → 整次读取 fail closed（§5.5-2）；② 不向现有 `_replay_behind` 传过滤后不连续子集；③ 不跳过异属 Entry 推进游标；④ 不删除/改写任何 Entry 或全局链验证；⑤ 授权与归属检查在业务 payload 返回前完成。**简单按 executor_id 过滤 Entry 后直接交给现有 Replay 是禁止的**——会破坏 seq 连续性（:868）、prev_digest 链（:870）、checkpoint 绑定（:872-874）与 `expected_seq==head_seq`（:916），必然 fail closed。

**未来共享 Journal（M3-A/M5，D1-R1 保留，均未实现）**：若研究专属可验证视图，必须至少解决以下七项，缺一不可（全部 `DESIGN-OPTION`/`TODO`）：
1. 全局 seq 连续性如何维持（异属 Entry 占位但不破坏 `expected_seq`）；
2. `prev_digest` / checkpoint 的可验证性（占位 Entry 仍须链入哈希链）；
3. 异属 Entry 的业务 payload 不泄露给非归属方（redacted-entry）；
4. 当前 Executor 能验证自身 Entry 没有遗漏（witness/摘要证明）；
5. INTENT/RESULT 配对在过滤视图中仍可核对；
6. 本地 Replay 游标推进与全局扫描游标的关系（双游标，D1-R1 §11）；
7. 故障恢复与事务原子性（重放中途 Fail 的回滚与续放）。

**候选方向（均为 `DESIGN-OPTION`，未实现、未验证）**：redacted-entry（异属 Entry 仅留签名骨架）、占位证明、Merkle witness/专属可验证视图、双层 Journal（全局审计 + 私有恢复，D1-R1 M5）。若某方案需要额外证明结构或改变 Replay 协议，标记为**后续研究任务**，不在 R-A2/R-B/R-C 实现范围，不得据本阶段描述声称已支持共享 Journal 安全隔离。

---

## 6. 配置与密钥生命周期（任务 F）

### 6.1 信任来源责任
> **配置文件内容正确 ≠ 配置来源可信。** 所有配置（OS 映射、executor_id、Service 授权、ACL、Store 归属、公钥注册表、key_id/历史/撤销）由**部署方 ADMIN** 在可信环境登记与分发；Service 与 Executor 各自校验内容，但**配置的根信任在部署方**，代码只保证"不偏离已加载的可信配置"和"不一致时 fail closed"（`ARCH` + `DEPLOY-UNKNOWN`）。

### 6.2 配置清单与来源
| 配置 | 来源 | 加载 | 持久化/更新 | 恢复 |
| --- | --- | --- | --- | --- |
| OS 身份映射 | ADMIN 部署配置 | ServiceConfig.from_dict（`SRC` config.py:68-152） | 进程内不可变；变更须重启 + 重新分发 | 重启从同一配置重建（`DEPLOY-UNKNOWN` 恢复流程） |
| executor_id | 同上（映射 derived） | authorize() 解析 | 不可变 | 同上 |
| Service 授权配置 | 同上 | IdentityAuthorizer（:295-333） | 不可变 | 同上 |
| ACL | ADMIN 运维脚本（ps1:50-61） | 服务启动 verify_private_files | 带外执行 | 未配置 `journal_service_sid` 仅警告（`SRC` service_main:92-102） |
| ExecutionStore 归属 | 部署配置 + B-3 字段 | 写入时固化 | 随行持久化 | 迁移回填（§3.3-5） |
| Receipt 公钥注册表 | ADMIN 登记 | 双方各自加载 | 版本化 + 内容寻址 | 重启/DB 恢复须配套同名注册表（`DEPLOY-UNKNOWN`） |
| key_id / 历史密钥 | 同上 | 注册表索引 | 正常轮换 `Active→Retired` 保留历史至归档期（§4.3-4） | 旧密钥丢失/已移出 → 历史 Receipt 无法验 → fail closed |
| 轮换/撤销信息 | ADMIN 登记（含 `revoked_at`/撤销边界） | 注册表状态 | 追加式 | `Revoked`/`Compromised` 按 §4.4 默认拒验全部历史 Receipt |

### 6.3 配置漂移与失败分类
| 漂移场景 | 可恢复？ | 行为 |
| --- | --- | --- |
| Service/Executor 注册表指纹不一致 | 否（运行期） | `TRUST_CONFIG_MISMATCH` fail closed；须 ADMIN 重新分发一致配置 |
| OS 映射变更（新增/删除 executor） | 重启后恢复 | 变更须重新部署；进行中 operation 用签发时身份核验，映射删除后该身份不可恢复 |
| 数据库迁移（无归属字段） | 条件性 | 按 §3.3-5 回填；无法确定归属 fail closed |
| 服务重启 | 是 | 从固定配置重建；配置缺失/损坏 fail closed 不启动 |
| 历史 Receipt 恢复遇旧密钥丢失/已移出 | 否 | `EXECUTOR_KEY_MISSING_HISTORY` fail closed（§4.3-4 归档期须覆盖待恢复 Receipt） |
| 密钥泄露撤销 | 否（安全事件） | `Revoked`/`Compromised` 按 §4.4 默认拒验全部历史 Receipt → `EXECUTOR_KEY_REVOKED`；须 ADMIN 走重建/审计流程 |
| ACL 未配置 | 否（不能视为已隔离） | 仅警告；不得据此认定 R-A2 已解决 |
| 历史 Snapshot 可用性（C2-D） | 依赖部署归档 | 内容完整性 ≠ 来源真实性；缺失 fail closed（前置结论） |

> 明确不可恢复必须 fail closed 的四类：**注册表不一致、旧密钥丢失、归属无法回填、Journal 完整性失败**。可恢复的仅"重启后从可信配置重建"与"带外重新分发一致配置"。

### 6.4 配置摘要覆盖范围与 OS 身份认证职责边界（R2 新增，任务 C）

**核心结论（R2）**：Service/Executor 配置摘要（内容寻址，`canonical_digest` 思路）**只用于检测双方配置漂移，不承担 OS 进程身份认证**。摘要相同仅证明"双方加载了相同配置内容"，**不能证明调用进程就是可信 Executor**；进程身份必须由操作系统实时提供（§2.5）。

**建议摘要覆盖字段（`DESIGN-OPTION`/`TODO`，实现任务包冻结精确集合）**：① Journal Service SID（`journal_service_sid`，当前 `SRC` config.py:59 可空、未配置仅警告 service_main:92-102）；② Executor 进程 SID 或运行账户（当前 `executor_account_sids` 用于 ACL DENY，config.py:60，非"当前进程身份"）；③ SID → executor_id 映射（`os_identity_to_executor_ids`，config.py:55）；④ Journal 实例标识（DB 路径/实例 id，config.py:50-51）；⑤ Executor 实例标识（本地客户端实例 id）；⑥ 配置版本/schema 版本（当前 `ServiceConfig` **无独立 config_version/schema_version 字段**，`SRC` config.py:45-65——若引入须新增字段，属 `TODO`）。摘要计算须排除易变/非语义字段，采用规范化序列化（`canonical_digest`，`ARCH`）。

**四类信任严格区分（不可互相替代）**：
| 类别 | 回答的问题 | 机制 | 不是 |
| --- | --- | --- | --- |
| 配置内容完整性 | 双方加载的配置是否一致 | 内容寻址摘要比对 | 来源真实性 |
| 配置来源真实性 | 配置是否由可信 ADMIN 登记分发 | 部署方签名/访问控制（信任根在部署方，§6.1） | 摘要本身 |
| 当前进程 OS 身份真实性 | 此刻调用/恢复的进程是谁 | OS token SID 实时获取（§2.5，Named Pipe 客户端 / Executor 本进程） | 配置摘要 / 请求参数 / 目录名 |
| OS 身份→executor_id 授权关系 | 该身份有权操作哪个 executor | 单值映射（SID 主键，§1.3） | 进程身份本身 |

**OS 身份认证要求（`TODO`，与 §2.5 一致）**：① Executor 进程身份必须从**操作系统**获取（真实 token SID）；② **请求体、命令行普通参数、目录名、配置摘要都不能代替 OS 身份**；③ Executor 本地映射配置由部署方 ADMIN 保护、不可由请求参数覆盖；④ 本地 OS 身份解析出的 executor_id 与已验证 INTENT.executor_id 比较（§2.5-4）；⑤ 无法获取 OS 身份、映射缺失、多值映射或配置摘要不一致 → fail closed（`OS_IDENTITY_UNAVAILABLE`/`NO_EXECUTOR_MAPPING`/`TRUST_CONFIG_MISMATCH`）。

**信任根边界**：不引入 A2-2 票据体系、不新增外部身份服务、不扩大当前信任根。当前方案仍依赖：操作系统身份隔离、配置文件访问控制、Journal Service ACL、Executor 进程运行账户、部署方密钥登记与分发——**全部属于部署信任假设（`DEPLOY-UNKNOWN`），不写成已通过真实多账户部署验证**。配置摘要相同不构成"进程身份已认证"的证据。

---

## 7. 实现契约（任务 G，可直接拆任务包）

### 7.1 R-A2 实现契约
- **输入**：Service 侧 OS token 身份（`CallerIdentity`）+ Executor 进程自身 OS 身份（§2.5）、claimed executor_id（**仅一致性核对，非信任源**）、已签名 INTENT.executor_id。
- **行为**：配置加载强制单值映射（SID 主键，§1.3）；Service 读取侧新增 operation 级归属检查（§5.5）；Executor 编排层用本地 OS 身份入事务前一次性比对；覆盖 A/B/C 三路径含路径 A 短路点。
- **失败码**：`OS_IDENTITY_UNAVAILABLE`、`NO_EXECUTOR_MAPPING`、`EXECUTOR_NOT_AUTHORIZED`、`READ_FORBIDDEN`、`CALLER_INTENT_MISMATCH`、`TRUST_CONFIG_MISMATCH`。
- **不做**：不引入票据；不运行时改映射；不修改已冻结写入侧 `authorize()` 语义；不让请求参数覆盖本地身份解析结果。

### 7.2 R-B 实现契约
- **Schema**：`executions` 与 `e1c_status` 加 `executor_id TEXT NOT NULL`；索引 `(executor_id, operation_id)`。
- **行为**：所有读写/幂等/核对接口带归属约束；归属值取已认证 executor_id；operation_id 跨 executor 冲突 fail closed。
- **失败码**：`EXECUTOR_OWNERSHIP_CONFLICT`、`LEGACY_OWNERSHIP_UNKNOWN`、`RECONCILIATION_EXECUTOR_MISMATCH`。
- **不做**：不引入自动 INSERT / `restore_completed` 补写；不改四字段核对的 fail-closed 语义。

### 7.3 R-C 实现契约
- **配置**：新增 `(executor_id, key_id) → {public_key, status, revoked_at}` 注册表（含 `Active`/`Retired`/`Compromised`/`Revoked` 状态与归档期）；**新增 V4 Receipt**（`RECEIPT_FIELDS_V4 = V3 | {executor_key_id}`，签名覆盖）；历史 V1/V2/V3 走部署方历史公钥绑定配置；双方注册表/历史绑定内容寻址摘要比对。
- **行为**：V4 按 Receipt 自带签名覆盖的 key_id 选公钥验签；历史版本按绑定配置验签；正常轮换 `Active→Retired` 保留历史验签；泄露撤销按 §4.4 保守策略（默认 `Revoked` 一律拒验历史）；未知/撤销/缺失历史 key/字段缺失多余/未知版本 fail closed。
- **失败码**：`EXECUTOR_KEY_ID_UNKNOWN`、`EXECUTOR_KEY_REVOKED`、`EXECUTOR_KEY_MISSING_HISTORY`、`TRUST_CONFIG_MISMATCH`、`RECEIPT_VERSION_UNSUPPORTED`、`RECEIPT_FIELDS`（复用既有码，见 §4.0）。
- **不做**：不把 Allocation snapshot 当 Executor 公钥注册表；不改 Journal Entry 签名密钥；不改既有 V1/V2/V3 字段集、envelope 配对与原始签名语义（V4 为独立版本演进，§4.0）；不伪造/补写历史 Receipt 的 key_id；不假设 Receipt 自带可信签署时间（§4.4）。**当前源码无 V4——以上均为待实现 `TODO`。**

### 7.4 三路径统一检查契约
- 统一检查函数 `check_recovery_authorization(caller, executor_id, intent_executor_id, ...)`，三路径在 §5.4 三处调用；七项检查（①②③④⑤⑥⑦）**全部不可省略**。**R1 修正**：路径 A 不再有 Receipt 验签省略分支（§5.3），三路径 Receipt 验签行为完全一致。
- 失败码：`CALLER_INTENT_MISMATCH`、`READ_FORBIDDEN`；Receipt 验签失败按 §7.3 key 状态失败码处理（不再有 `PATH_A_TRUST_STALE`）。

### 7.5 Schema 变更清单
1. `executions` + `executor_id TEXT NOT NULL`（迁移回填）。
2. `e1c_status` + `executor_id TEXT NOT NULL`（迁移回填）。
3. 新增索引 `(executor_id, operation_id)` 于两表。
4. `e1c_meta` 不加字段（每实例独立库）。
5. 新增 **V4 Receipt** = `RECEIPT_FIELDS_V3 | {executor_key_id}`（签名覆盖，§4.0）——属凭证格式演进，需独立版本契约；**不是**在 V2/V3 上直接加字段。当前源码无 V4（`TODO`）。

### 7.6 配置变更清单
1. Service 配置：`os_identity_to_executor_ids` **配置加载时强制 `len == 1`，基数 ≠ 1 拒绝加载/拒绝启动**（R1：代码级强制，非部署约定；SID 主键，account 不得覆盖，§1.3/§2.5）；`executor_public_keys` 升级为 keyed-by-key_id 注册表 + 状态/历史/撤销（§4.3）。
2. Executor 配置：新增**本地 OS 身份 → 单值 executor_id 可信映射**（§2.5，进程启动注入、不可由请求覆盖）+ 客户端可信公钥注册表（与 Service 内容寻址绑定）。
3. 部署配置补充：ACL 执行证明、`journal_service_sid` 必填策略、DB 恢复流程、Receipt 归档期/撤销生效边界（§4.3-4、§4.4）。

### 7.7 迁移与兼容性要求
- 旧库回填：`executor_id` 由部署方按库唯一归属填入；不可确定 → fail closed。
- 旧 Receipt（V1/V2/V3，无 key_id）：按部署登记的**历史公钥绑定**（executor_id + 版本 + 公钥 + 保留策略）验证，或 fail closed；**不得**用当前 Active key 盲验、不得无凭据默认通过、不得补写 key_id（§4.0-5/6）。
- 兼容边界：既有 Receipt V2/V3 与 envelope v1/v2 配对规则不变；V4 为独立版本（§4.0）；不迁移/不重签历史 Receipt；普通 D10、D11、Allocation Receipt、Journal envelope 不变。

### 7.8 已有测试覆盖与缺口
**已有测试（`TEST`，仅证明被测逻辑，不等于端到端安全证明）**：
- 写入侧授权：`test_e1_9_b_identity.py` I01 接受映射 executor、I02 拒绝未知 OS 身份、I03 拒绝映射外 executor、I04 配置期拒绝无公钥 executor、I05 OS-backed 默认必需、I06 Service 拒绝 claim 不匹配（`TEST`；`SRC` identity.py:302-333）。
- 生产身份模式：I07 impersonation 为生产默认、I08 非法模式构造期拒绝（`TEST`；`SRC` journal_ipc.py）。
- 文件 ACL：`test_e1_9_b_fileacl.py` F02 Executor 读授权失败、F06 服务 SID 被拒绝时 fail closed、R01/R02/R03 部署形状验证（`TEST`；`SRC` ps1:50-61）。注意这些为**单进程/模拟 SID** 测试，非真实多账户部署验收。
- Receipt 验签：`test_e1_9_b_receipt.py` V04 错误公钥拒绝、V05 executor_id 不匹配拒绝；V3 系列 V3_04/V3_05 覆盖 Allocation 侧 key-id（**不是** Executor 公钥轮换）（`TEST`；`SRC` validator.py:199-221）。
- Journal 身份继承：`test_e1_journal.py` `test_executor_id_from_signed_intent_orders_by_signed_seq` 与 `_detects_tampered_helper_seq`（`TEST`；`SRC` journal.py:401-436）。
- 恢复 fail-closed：`test_e1_9_b_recovery.py` R04 同 key 不同 payload 结果冲突、`test_e1_9_c_integration.py` 四字段核对与 C2-C2 Store 缺失场景（`TEST`；`SRC` :694-745, :988-996）。

**覆盖缺口（`TODO`）**：
- **读取侧 operation 级身份检查无任何测试**（`authorize_read` 只测"映射有键"）；`get_entries_from` 逐条归属同属空白；
- **三路径身份比较**（含路径 A 短路点）无测试；**路径 A 每次重新验签**当前代码也未实现（:979 直接返回）；
- **配置加载拒绝多值映射 / SID 主键一致性**无测试（当前 `ServiceConfig.from_dict` 接受 `frozenset[str]` 多值，config.py:121-132）；
- **Executor 本地 OS 身份绑定**（进程身份获取/映射/与 INTENT 比对/不可覆盖）无测试——当前构造无此参数（:663-688）；
- **Store/State 归属字段**与跨 executor operation_id 冲突无测试；
- **Executor 公钥注册表 key_id / Active-Retired-Revoked 状态 / 撤销前后保守策略 / 双方指纹不一致**无测试（Allocation 侧 V3 覆盖不能替代）；
- **真实多账户 OS 身份与 ACL 跨账户拒绝**为环境门控、未实测（`DEPLOY-UNKNOWN`）。

### 7.9 新增测试清单
| 编号 | 测试 | 证据 |
| --- | --- | --- |
| T-A1 | 读取侧 caller executor_id ≠ INTENT.executor_id → `READ_FORBIDDEN`（operation 级） | TODO |
| T-A2 | 三路径各自身份检查（含路径 A 短路点）拒绝越权 | TODO |
| T-A3 | 配置加载拒绝多值映射（基数 ≠ 1）、SID 主键与 account 冲突拒绝；单值正常 | TODO（单值已有 I01-I03 部分覆盖） |
| T-A4 | Executor 本地 OS 身份获取失败/映射缺失/与 INTENT 不符 → fail closed；请求参数无法覆盖本地身份 | TODO（§2.5） |
| T-A5 | `get_entries_from` 逐条归属：出现异属 Entry 整次读取 fail closed（不返回过滤后子集）；不被跳过推进游标；全局链验证仍覆盖全部 Entry | TODO（§5.5/§5.6） |
| T-B1 | executions/e1c_status 归属字段约束与跨 executor operation_id 冲突 | TODO |
| T-B2 | 历史行无归属 → fail closed；回填后正常 | TODO |
| T-C1 | V4：`executor_key_id` 签名覆盖、按 (executor_id,key_id) 选公钥、字段缺失/多余/未知版本 fail closed；`Active→Retired` 轮换历史仍可验、`Revoked`/`Compromised` 拒验；历史 V1/V2/V3 按绑定配置验签且不得补写 key_id、不得 Active key 盲验 | TODO（Allocation 侧 V3_05 有类似但不覆盖 Executor；当前源码无 V4） |
| T-C2 | Service/Executor 注册表指纹不一致 fail closed；各密钥状态转换语义 | TODO |
| T-E1 | 三路径统一检查矩阵逐格覆盖；**路径 A 每次重新验签且失败不短路**（无省略分支） | TODO |
| T-F1 | 配置漂移（重启/迁移/旧密钥丢失/归档期届满）恢复或 fail closed | TODO |

### 7.10 安全失败码建议（汇总）
`OS_IDENTITY_UNAVAILABLE`、`NO_EXECUTOR_MAPPING`、`EXECUTOR_NOT_AUTHORIZED`、`READ_FORBIDDEN`、`CALLER_INTENT_MISMATCH`、`EXECUTOR_OWNERSHIP_CONFLICT`、`LEGACY_OWNERSHIP_UNKNOWN`、`RECONCILIATION_EXECUTOR_MISMATCH`、`EXECUTOR_KEY_ID_UNKNOWN`、`EXECUTOR_KEY_REVOKED`、`EXECUTOR_KEY_MISSING_HISTORY`、`TRUST_CONFIG_MISMATCH`。
（R1 移除原 `PATH_A_TRUST_STALE`——路径 A 不再有验签省略/缓存陈旧分支；Receipt 验签失败统一走 §7.3 key 状态失败码。）
所有失败码统一 fail closed：**不 Dispatch、不签 Receipt、不追加 RESULT、不推进游标、不写本地状态**。

### 7.11 后续实现顺序与依赖（R1 修正）
```
1. R-A2 身份绑定（OS SID → 单值 executor_id；Service + Executor 双层）
        ↓
2. R-B Store 归属字段 + 迁移（executor_id 值取 R-A2 的已认证结果）
        ↓
3. R-C Receipt 公钥注册表 + key_id 生命周期（独立密钥信任域）
        ↓
4. 三路径统一检查点（消费 R-A2/R-B/R-C 三项结果）
        ↓
5. 三路径集成审计 + T-A..T-F 全量测试
```
**R1 修正依据（审查意见任务 4）**：原顺序把 R-C 置于 R-A2 之前，并称"caller↔INTENT 比对需 R-C 注册表确定可信 key"，这是**把两个不同密钥信任域混为一谈**，须纠正：

- **R-A2 的 caller→INTENT 绑定不依赖 R-C**。它比较的是"OS SID 经单值映射得到的 executor_id"与"**已签名 INTENT.executor_id**"。INTENT 归属来自 **Journal Entry 签名域**（`journal_signing_key_b64` → `entry_signature`，服务端验签，`journal.py:317-345`），与 Executor Receipt 公钥注册表**无关**。因此 R-A2 可先实现、独立验收。
- **R-C 管理的是 Executor Receipt 公钥域**（`executor_public_keys`/新 keyed registry → `validate_result_receipt`，`validator.py:208-221`），回答"结果是否由 Executor 签署"，不参与"调用者→INTENT"归属判断。
- **R-B 的归属值依赖 R-A2**：`executions`/`e1c_status` 新增 `executor_id` 的写入值必须来自 R-A2 的已认证 executor_id（§3.3-2），不能来自调用方参数或文件路径；故 R-B 排在 R-A2 之后才有可信值来源。
- **三路径统一检查点依赖三者齐备**：统一函数 `check_recovery_authorization` 消费身份（R-A2）、Store 归属（R-B）、Receipt 验签与 key 状态（R-C），故置于最后。

**代码依赖小结**：R-A2 ──(提供已认证 executor_id)──▶ R-B；R-C 与 R-A2/R-B 无实现依赖（独立密钥域），但为便于"身份→归属→密钥→统一"分阶段验收而排在 R-B 之后；统一检查点消费三者。若后续需要并行，R-C 可与 R-A2 并行开发，但**不得**把 R-C 描述为 R-A2 的前置条件。

---

## 8. 已解决 / 未解决 DEPLOY-UNKNOWN 汇总

| 项 | 状态 | 说明 |
| --- | --- | --- |
| OS 身份 → executor_id 是否生产单值 | `DEPLOY-UNKNOWN`（代码强制已冻结） | 配置加载拒绝基数 ≠ 1（§1.3）已冻结；真实生产配置能否满足仍需部署方书面确认，阻塞 R-A2 上线验收 |
| 多 Executor 是否共用 OS 账户 | `DEPLOY-UNKNOWN` | 若为是，A2-1 前提破裂，需升级 A2-2 |
| ACL 是否实际执行并生效 | `DEPLOY-UNKNOWN` | 未配置时仅警告；跨账户拒绝未实测 |
| 每实例 Journal/Store 独立路径 | `DEPLOY-UNKNOWN` | 仓库无生产配置文件 |
| DB 恢复/备份责任方与流程 | `DEPLOY-UNKNOWN` | 阻塞身份/密钥一致性验收 |
| Receipt 公钥由谁登记/分发 | `DEPLOY-UNKNOWN`（设计已冻结） | 责任方须部署方书面确认 |
| 历史 Receipt 默认 key / 归档期 | `DEPLOY-UNKNOWN`（策略已冻结） | 归档期与撤销生效边界须 ADMIN 登记（§4.3-4/§4.4）；当前 Receipt 无可信签署时间，默认撤销即拒验 |
| 配置摘要字段与分发 | `DEPLOY-UNKNOWN`（设计已冻结） | 摘要只检漂移不认证进程（§6.4）；字段精确集合/版本字段由实现任务包定，当前 ServiceConfig 无 config_version |
| 共享 Journal 安全隔离 | `DESIGN-OPTION`（未实现） | M2 独立 Journal 是部署假设；异属 Entry fail closed 已冻结，共享 Journal 视图须解决 §5.6 七项 |

---

## 9. 研究路线与边界（任务 10）

- **M2 是当前工程基线**：本阶段所有契约围绕 M2（独立 Journal + 独立 Store）设计，服务于当前原型的 R-A2/R-B/R-C 阻断问题。
- **M5 仍是长期 IAM 架构候选**：D1-R1 的 M5（私有恢复域 + 全局协调审计层）方向完整保留，本阶段未否定、未删除；全局多 Agent 预算协调与私有恢复域的关系留待后续设计（D3 及之后）。
- **本阶段不实现**全局预算协调层、不设计完整 Web 页面；Web 管理平台仍属 IAM 总体交付范围，后续应通过可信后端 API 接入身份、授权、预算与审计机制，不得由前端直接持有信任根。
- **不放弃 D1-R1 的 M3-A/M3-C 研究**：本阶段以 M2 为工程选择不等于判定 M3-A/M5 架构不可行。共享 Journal 的 redacted-entry/占位证明/Merkle witness/双层 Journal 均为 `DESIGN-OPTION`、未实现（§5.6），需要额外证明结构或改变 Replay 协议的部分列为后续研究任务，不在 R-A2/R-B/R-C 实现范围。

---

## 10. 边界声明

- 本阶段为**设计契约修订**：R1 修订六处契约歧义（§1.3/§2.3/§2.5/§4.3/§4.4/§5.3/§5.5/§7.11）；R2 修订三处（§4.0 Receipt V4 与类型引用、§5.5/§5.6 读取与 Replay 兼容边界、§6.4 配置摘要与 OS 身份边界）。未修改任何生产代码、测试、Schema、配置、ACL 脚本；未运行任何测试或部署实验；未实现 R-A2/R-B/R-C。
- 所有结论标注证据类型（`SRC`/`TEST`/`ARCH`/`DESIGN-OPTION`/`DEPLOY-UNKNOWN`/`TODO`）；**架构推导未动态复现**，不声称任何身份攻击或恢复路径行为已在真实部署中实测、阻断或通过。
- **V4 Receipt、`executor_key_id`、按 key_id 选公钥、共享 Journal 可验证视图均为待实现设计契约（`TODO`）——当前源码不支持，不声称已实现或已验证**（§4.0/§5.6）。
- 不声称 M2 已在真实多账户环境验证；不声称 ACL 已生效、跨账户拒绝已实测；不声称 R-A2/R-B/R-C 已实现；不声称 H1′ 已解除。
- 不把测试通过描述为形式化安全证明；不声称跨存储原子性、exactly-once、匿名性或 ZK 性质。
- R1 的密钥撤销策略（§4.4）与路径 A 每次验签（§5.3）是**设计契约选择**，不是已验证的安全结论；其代价（历史 Receipt 恢复失败、多一次验签）如实声明。
- "配置文件内容正确"不等于"配置来源可信"——根信任在部署方（§6.1）；**配置摘要相同只证明配置内容一致，不证明进程 OS 身份真实**（§6.4）。
- C2-D 的历史 Snapshot 内容完整性与本阶段的身份/归属/密钥信任是**不同维度**，互不替代。
- 未重写或删除 D1/D1-R1/D2/D2-R1 的有效结论；M2 基线、B-3、C-1、A2-1 三项方案及 R1 六项均不推翻；未扩大到 D3 或 IAM 全局协调层实现；D2-R2 为最后一次设计文档修订。
- 本阶段到此停止，等待独立审查；通过后再进入 R-A2/R-B/R-C 实现任务包，不自动进入实现阶段。

---

**本阶段停止声明：B1-4.6-C2-C3-D2-R2 — Receipt V4 版本契约、Journal 读取与 Replay 兼容边界、配置摘要与 OS 身份边界三项已收紧；R1 六项保持；等待独立审查，未实现、未部署、未进入实现阶段。**
