# B1-4.6-C2-C3-D2 — Executor 身份、Store 归属与密钥信任设计

**阶段类型**：设计冻结阶段（只冻结设计契约，**不实现生产代码**，不运行部署实验）
**基线 commit**：`e34f86a02b803d2fcdc4267d9af26d24a4b8afe9`（D1-R1 提交，parent `59ce2ef`）
**原分支**：`p2-5-1-c-2-c3-d1-r1-m3-replay-design`
**本阶段分支**：`p2-5-1-c-2-c3-d2-identity-store-key-design`
**唯一新增文件**：`docs/research/B2-3-1-B1-4-6-C2-C3-identity-store-key-design.md`
**前置资料**：`B2-3-1-B1-4-6-C2-C3-design-audit.md`、`B2-3-1-B1-4-6-C2-C3-deployment-facts.md`（含 R1 修订）、`B2-3-1-B1-4-6-C2-C3-deployment-model-design.md`（含 D1-R1 修订）

> 本阶段**不修改**生产代码、测试、Schema、配置、ACL 脚本；**不实现** R-A2/R-B/R-C；**不运行**测试或部署实验；**不声称** M2 已在真实多账户环境验证；**不重写或删除** D1/D1-R1 的有效结论；**不扩大**到 D3 或 IAM 全局协调层实现。
> 本文档冻结的是**设计契约**，供后续 R-A2/R-B/R-C 独立实现任务包直接引用；冻结不等于已实现、不等于已测试、不等于已部署。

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
- **R-A2 推荐 A2-1**：OS 身份 → 单值 executor_id 绑定；Service 层与 Executor 层**双层**校验，统一检查点覆盖三路径（含路径 A 短路点）。拒绝 A2-2（可信进程/实例票据）作为当前实现，理由是无可信进程身份基础设施、票据会扩大信任根且当前 OS 身份已足够。
- **R-B 推荐 B-3**：持久化 executor_id 归属字段（写入 `executions` 与 `e1c_status` 两表）+ 保留部署级独立 Store 隔离。拒绝 B-2（纯部署隔离）作为唯一保证，因文件路径/目录名/调用方传入值均非可信归属证明。
- **R-C 推荐 C-1**：Executor 客户端持有**可信公钥注册表**（executor_id + key_id → 公钥，含历史密钥与轮换/撤销），与 Service 注册表内容寻址绑定；C-2 纯 Service 代验会使客户端丧失独立验签能力，C-3 作为 C-1 的强化演进方向保留。

### 三路径统一检查点
`调用者身份 → executor_id → INTENT 归属 → Entry 验签 → Receipt 验签 → Store 归属 → 本地状态写入`，三条路径**身份与归属检查完全相同**；仅 Receipt 验签在路径 A 允许"复用已验证结果"的省略（须满足 §5.3 的严格条件），Entry 验签/Store 归属不可省略。

### 关键源码事实（本阶段锁定）
1. OS 身份由 Named Pipe client token 取得（`SRC` journal_identity.py:171-208, 211-243），非请求体字段。
2. `authorize()` 做三件事：OS-backed 校验 → claimed executor_id 在映射白名单 → 公钥存在（`SRC` :302-323）；`authorize_read()` 只查映射有键，**不绑定 executor_id、无 operation 级过滤**（`SRC` :325-333）。
3. `executor_public_keys` 是 `executor_id → 单一公钥`，**无 key_id、无历史、无轮换**（`SRC` journal_service_config.py:56, 134-152, 234-239）；allocation_trust_snapshots 虽有 key_id 层但属 Coordinator 信任，与 Executor Receipt 公钥**不同域**（`SRC` :61-65, 154-205）。
4. `executions`（execution_store.py:31-35）与 `e1c_status`（journal_backed_executor.py:117-121）**均无 executor_id 列**；`e1c_meta` 为全局单调游标（:122, 209-227）。
5. `executor_id` 在 `_UNSIGNED_ENTRY_FIELDS`（journal.py:112-119），被 entry_digest + entry_signature 覆盖；RESULT 的 executor_id 继承自已签名 INTENT（:401-436）。
6. 三路径均 fail-closed：路径 A 四字段核对（:975-979）、路径 B 先验 RESULT 再核对现有 Store 行（:988-996）、Replay 逐条核对且失败整事务回滚（:891-905）；**均不 INSERT、不 `restore_completed`、不 Dispatch、不重签**（`SRC`）。
7. `recover_result_from_entry` 用 `entry.get("executor_id")`（已签名）作 Receipt 验签的 `intent_executor_id`，用**单一注入** `_pubkey` 验签，**不比较当前进程身份**（`SRC` :314-367, :679）。
8. Entry 签名密钥（`journal_signing_key`）与 Receipt 签名密钥（executor key）是**两套独立密钥、两个验证位置**（`SRC` journal.py:52-54 vs journal_receipt_validator.py:208-221）。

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
| A5 | Windows SID ↔ executor_id 映射？ | **单值优先**：一个 Executor OS 身份映射唯一 executor_id；白名单多值仅作受限例外（§1.3） | `SRC` journal_service_config.py:55, 121-133；`DEPLOY-UNKNOWN` |
| A6 | ACL 如何阻止跨 Executor 访问 Journal？ | Service 账户 + SYSTEM + Administrators 保留权限，Executor 账户显式 DENY；**是否已执行并生效未知** | `SRC` ps1:50-61；`DEPLOY-UNKNOWN` |
| A7 | Journal Service 重启 / Executor 重启 / DB 恢复时身份与密钥一致性？ | 配置由 ADMIN 部署时固定、进程生命周期内不可变；重启从同一配置重建；DB 恢复须配套同名配置 | `SRC` journal_service_config.py:11-19；`DEPLOY-UNKNOWN`（恢复流程） |

### 1.3 OS 映射基数比较与推荐
| 方案 | 描述 | 评价 | 证据 |
| --- | --- | --- | --- |
| 单值映射 | 一个 OS 身份 → 唯一 executor_id | **推荐**：claim 选择余地为零，冒充面最小；`authorize()` 的 `claimed_executor_id not in allowed` 检查退化为严格相等 | `DESIGN-OPTION`；`SRC` identity.py:314-317 |
| 一对多白名单 | 一个 OS 身份 → 多个 executor_id | **受限例外**：仅在同账户确实承载多实例且实例身份另有隔离时使用；否则调用者可任选 executor_id 冒充 | `SRC` config.py:55 允许 frozenset；`ARCH` |
| 多 Executor 共用账户 | 多 Executor 同一 OS 账户 | **拒绝作为基线**：OS 身份无法区分调用者，`authorize()` 的 executor_id 退化为可任意选择的 claim | `ARCH`；`DEPLOY-UNKNOWN`（是否真实存在） |

> **不得误写**：配置生成器当前只产出单元素列表（`scripts/create_journal_service_config.py:87`），这是**生成器形状**，不是运行时约束——`ServiceConfig` 明确接受 `frozenset[str]` 多值（config.py:55, 132）。运行时单值必须由部署配置与 R-A2 契约共同保证，不能靠生成器假设。

### 1.4 推荐理由
单值映射把"OS 身份认证"与"executor_id 归属授权"串成一条确定链：OS 认证确定唯一身份 → 映射确定唯一 executor_id → 与已签名 INTENT.executor_id 严格相等。**不依赖**客户端 claim 的可信度（claim 仅作一致性核对），**不引入**票据等新信任根。多 Agent 场景通过"多 Executor 各一实例"支持，不靠"一个账户承载多个 executor_id"。

### 1.5 仍为 DEPLOY-UNKNOWN 的事实与影响
真实 OS 账户分配、SID 映射是否单值、ACL 是否实际执行、DB 恢复流程——仓库无法确定（`.gitignore` 排除配置文件）。影响：R-A2 的"当前调用者"锚点实现虽可按 A2-1 冻结，但**上线前必须由部署方书面确认 A4/A5/A6/A7**，否则单值映射的安全前提不成立。此项不阻塞设计冻结，阻塞真实部署验收。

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
1. **两层都做**：Service 层在读取 RESULT 前，用 `authorize_read` 得到的 OS 身份解析出唯一 executor_id，与已签名 INTENT.executor_id 比对（`caller_executor_id != intent_executor_id` → `READ_FORBIDDEN`）；Executor 层在执行恢复写入前，用本进程 OS 身份映射的 executor_id 再比对一次。**双层不可互相替代**：Service 层防越权读取，Executor 层防"读得到但错写"。
2. **授权范围分级**（回答任务包问题 5）：
   - `get_entry` / `get_entries_from`：需"能读指定 operation 的 RESULT/INTENT"，**必须** operation 级归属过滤（§2.4）。
   - `get_checkpoint` / `get_head` / `verify_integrity`：全链元数据，只读 digest 不读业务 payload，可保持"已映射身份可读"，但**不得**据此推断读取者有权恢复业务结果。
3. **共享 OS 身份**：A2-1 下不允许（单值前提）；若 `DEPLOY-UNKNOWN` 确认为多值白名单，必须升级到 A2-2 或按实例隔离，否则 claim 可被用于冒充（§1.3）。
4. **重启恢复**：身份映射与授权规则来自 ADMIN 固定的 ServiceConfig，进程重启不重新协商（`SRC` config.py:11-19）；R-A2 实现须拒绝任何运行时改映射的接口。

### 2.4 四类机制严格区分（不可互相替代）
| 机制 | 回答的问题 | 当前是否具备 | 本阶段结论 |
| --- | --- | --- | --- |
| OS 身份认证 | 调用者是谁 | `SRC` 具备（token SID） | 保留，作为锚点 |
| executor_id 归属授权 | 该身份有权操作哪个 executor | **读取侧缺失**（`SRC` authorize_read） | TODO：R-A2 补齐 |
| Entry 签名验证 | Journal 记录未被篡改 | `SRC` 具备（服务端验签） | 保留，不替代身份 |
| Receipt 签名验证 | 结果由 Executor 签署 | `SRC` 具备（单一公钥） | 保留，不替代身份 |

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
2. **key_id 进入签名对象与可信配置**：Receipt payload 增 `executor_key_id`（签名覆盖）；注册表按 `(executor_id, key_id) → 公钥` 索引，历史 key 保留至其签署的 Receipt 过期（`TODO`）。注意与既有 Allocation `coordinator_key_id`（validator.py:114-128）区分——两者是不同域。
3. **轮换处理**：进行中 operation 用签发时的 key_id 验到底（Receipt 自带 key_id）；新 operation 用当前 key；旧 key 在其覆盖的最后一条 Receipt 完成归档前不得停用（`DESIGN-OPTION`）。
4. **异常 fail closed**：未知 key_id（`EXECUTOR_KEY_ID_UNKNOWN`）、已撤销 key（`EXECUTOR_KEY_REVOKED`）、缺失历史 key（`EXECUTOR_KEY_MISSING_HISTORY`）、Service/Executor 注册表指纹不一致（`TRUST_CONFIG_MISMATCH`）全部拒绝恢复（`TODO`）。
5. **配置一致检测**：双方注册表计算内容寻址摘要（可复用 `canonical_digest` 思路），启动时/恢复前比对；不一致 fail closed（`ARCH`）。
6. **两把密钥不可混淆**：Journal Entry 签名密钥（服务端）与 Executor Receipt 签名密钥在配置、域、验证位置三处分离，R-C 只改 Receipt 侧（`SRC` journal.py:52-54 vs validator.py:208-221）。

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
| ⑤ Receipt 验签 | **可省略**（条件见 §5.3）；当前确实跳过（:979） | 必须（`recover_result_from_entry`） | 必须（逐条 :891-895） |
| ⑥ Store 归属（B-3 字段） | 必须（四字段核对 :975，加归属） | 必须（:993，加归属） | 必须（逐条 :902，加归属） |
| ⑦ 本地状态写入 | 不写（直接返回） | 写 E1CLocalState（`put_status`） | 写状态 + 游标，失败整事务回滚 |

### 5.2 三条路径必须完全相同 vs 可省略
- **完全相同（不可省略）**：①②③⑥ 四条——身份、归属、INTENT 归属、Store 归属。**不因路径 A 已有本地记录而跳过**（任务包明确要求）。
- **④ Entry 验签**：三条路径都由服务端在进入编排前完成，Executor 不重复验；但路径 A 进入编排时仍执行 `verify_integrity`（:948），实际已覆盖。
- **⑤ Receipt 验签**：路径 B/C 必须本次验签；路径 A 允许省略，理由见 §5.3。

### 5.3 路径 A 省略 Receipt 验签的严格条件（不可放宽）
路径 A 当前 `:967-979` 命中即返回本地 receipt、**不做本次 Receipt 验签**。允许保留省略的唯一条件（全部满足，否则必须补验）：
1. 本地记录写入时（路径 B/C）已通过 ⑤ Receipt 验签并绑定可信 key_id（`SRC` 写入路径验证存在）；
2. 本次执行 ① ② 身份与归属检查，且 ⑥ Store 四字段核对含 executor_id 归属；
3. 本地 receipt 的 key_id 仍在客户端可信注册表且未撤销（§4.3）；
4. 若任一条件不满足 → **不得短路**，转入路径 B 重新验签或 fail closed（`LOCAL_RECEIPT_TRUST_STALE`）。
> 边界：本阶段只冻结"省略条件"，不修改当前代码；当前代码**不满足**条件 1/2/3（无 key_id、无身份检查），故实现阶段必须补齐或强制复验。

### 5.4 插入检查点的位置（契约）
- **Service 层**：`_get_entry`/`_get_entries_from` 在 `authorize_read` 后、返回 entry 前，加入"caller executor_id == 目标 operation 已签名 INTENT.executor_id"检查（`READ_FORBIDDEN`）；`get_checkpoint`/`get_head`/`verify_integrity` 保持元数据可读但标注"不构成业务恢复授权"。
- **Executor 层**：`execute_with_journal` 在 `:934` derive_request_identity 之后、`:944` `write_transaction` 内的三路径分派之前，一次性做本进程身份 → executor_id → 与 pending/INTENT 归属比对；路径 A 在 `:967` 命中前、路径 B 在 `:986` 取 entry 前、Replay 在 `_replay_behind` 每条 RESULT 前复用同一检查函数。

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
| key_id / 历史密钥 | 同上 | 注册表索引 | 轮换保留历史 | 旧密钥丢失 → 历史 Receipt 无法验 → fail closed |
| 轮换/撤销信息 | ADMIN 登记 | 注册表状态 | 追加式 | 撤销后旧 Receipt 按 §4.3 处理 |

### 6.3 配置漂移与失败分类
| 漂移场景 | 可恢复？ | 行为 |
| --- | --- | --- |
| Service/Executor 注册表指纹不一致 | 否（运行期） | `TRUST_CONFIG_MISMATCH` fail closed；须 ADMIN 重新分发一致配置 |
| OS 映射变更（新增/删除 executor） | 重启后恢复 | 变更须重新部署；进行中 operation 用签发时身份核验，映射删除后该身份不可恢复 |
| 数据库迁移（无归属字段） | 条件性 | 按 §3.3-5 回填；无法确定归属 fail closed |
| 服务重启 | 是 | 从固定配置重建；配置缺失/损坏 fail closed 不启动 |
| 历史 Receipt 恢复遇旧密钥丢失 | 否 | `EXECUTOR_KEY_MISSING_HISTORY` fail closed |
| ACL 未配置 | 否（不能视为已隔离） | 仅警告；不得据此认定 R-A2 已解决 |
| 历史 Snapshot 可用性（C2-D） | 依赖部署归档 | 内容完整性 ≠ 来源真实性；缺失 fail closed（前置结论） |

> 明确不可恢复必须 fail closed 的四类：**注册表不一致、旧密钥丢失、归属无法回填、Journal 完整性失败**。可恢复的仅"重启后从可信配置重建"与"带外重新分发一致配置"。

---

## 7. 实现契约（任务 G，可直接拆任务包）

### 7.1 R-A2 实现契约
- **输入**：OS token 身份（`CallerIdentity`）、claimed executor_id、已签名 INTENT.executor_id。
- **行为**：Service 读取侧新增 operation 级归属检查；Executor 编排层入事务前一次性身份比对；覆盖 A/B/C 三路径含路径 A 短路点。
- **失败码**：`OS_IDENTITY_UNAVAILABLE`、`NO_EXECUTOR_MAPPING`、`EXECUTOR_NOT_AUTHORIZED`、`READ_FORBIDDEN`、`CALLER_INTENT_MISMATCH`。
- **不做**：不引入票据；不运行时改映射；不修改已冻结写入侧 `authorize()` 语义。

### 7.2 R-B 实现契约
- **Schema**：`executions` 与 `e1c_status` 加 `executor_id TEXT NOT NULL`；索引 `(executor_id, operation_id)`。
- **行为**：所有读写/幂等/核对接口带归属约束；归属值取已认证 executor_id；operation_id 跨 executor 冲突 fail closed。
- **失败码**：`EXECUTOR_OWNERSHIP_CONFLICT`、`LEGACY_OWNERSHIP_UNKNOWN`、`RECONCILIATION_EXECUTOR_MISMATCH`。
- **不做**：不引入自动 INSERT / `restore_completed` 补写；不改四字段核对的 fail-closed 语义。

### 7.3 R-C 实现契约
- **配置**：新增 `(executor_id, key_id) → 公钥` 注册表（含历史/撤销）；Receipt payload 增签名覆盖的 `executor_key_id`；双方注册表内容寻址摘要比对。
- **行为**：客户端按 key_id 选公钥验签；轮换按 §4.3；未知/撤销/缺失历史 key fail closed。
- **失败码**：`EXECUTOR_KEY_ID_UNKNOWN`、`EXECUTOR_KEY_REVOKED`、`EXECUTOR_KEY_MISSING_HISTORY`、`TRUST_CONFIG_MISMATCH`。
- **不做**：不把 Allocation snapshot 当 Executor 公钥注册表；不改 Journal Entry 签名密钥；不改 Receipt v2/v3 字段集与 envelope 配对规则（除新增 key_id 字段的独立版本演进）。

### 7.4 三路径统一检查契约
- 统一检查函数 `check_recovery_authorization(caller, executor_id, intent_executor_id, ...)`，三路径在 §5.4 三处调用；路径 A 省略 Receipt 验签须满足 §5.3 四条件，否则复验。
- 失败码：`CALLER_INTENT_MISMATCH`、`PATH_A_TRUST_STALE`。

### 7.5 Schema 变更清单
1. `executions` + `executor_id TEXT NOT NULL`（迁移回填）。
2. `e1c_status` + `executor_id TEXT NOT NULL`（迁移回填）。
3. 新增索引 `(executor_id, operation_id)` 于两表。
4. `e1c_meta` 不加字段（每实例独立库）。
5. Receipt payload + `executor_key_id`（签名覆盖）——属凭证格式演进，需独立版本契约。

### 7.6 配置变更清单
1. Service 配置：`os_identity_to_executor_ids` 强制单值校验（部署契约层，非代码强制多值）；`executor_public_keys` 升级为 keyed-by-key_id 注册表 + 历史/撤销。
2. Executor 配置：新增客户端可信公钥注册表（与 Service 内容寻址绑定）。
3. 部署配置补充：ACL 执行证明、`journal_service_sid` 必填策略、DB 恢复流程。

### 7.7 迁移与兼容性要求
- 旧库回填：`executor_id` 由部署方按库唯一归属填入；不可确定 → fail closed。
- 旧 Receipt（无 key_id）：按部署登记的历史默认 key 验证，或 fail closed；**不得**无凭据默认通过。
- 兼容边界：Receipt v2/v3 与 envelope v1/v2 配对规则不变；普通 D10、D11、Allocation Receipt、Journal envelope 不变。

### 7.8 已有测试覆盖与缺口
**已有测试（`TEST`，仅证明被测逻辑，不等于端到端安全证明）**：
- 写入侧授权：`test_e1_9_b_identity.py` I01 接受映射 executor、I02 拒绝未知 OS 身份、I03 拒绝映射外 executor、I04 配置期拒绝无公钥 executor、I05 OS-backed 默认必需、I06 Service 拒绝 claim 不匹配（`TEST`；`SRC` identity.py:302-333）。
- 生产身份模式：I07 impersonation 为生产默认、I08 非法模式构造期拒绝（`TEST`；`SRC` journal_ipc.py）。
- 文件 ACL：`test_e1_9_b_fileacl.py` F02 Executor 读授权失败、F06 服务 SID 被拒绝时 fail closed、R01/R02/R03 部署形状验证（`TEST`；`SRC` ps1:50-61）。注意这些为**单进程/模拟 SID** 测试，非真实多账户部署验收。
- Receipt 验签：`test_e1_9_b_receipt.py` V04 错误公钥拒绝、V05 executor_id 不匹配拒绝；V3 系列 V3_04/V3_05 覆盖 Allocation 侧 key-id（**不是** Executor 公钥轮换）（`TEST`；`SRC` validator.py:199-221）。
- Journal 身份继承：`test_e1_journal.py` `test_executor_id_from_signed_intent_orders_by_signed_seq` 与 `_detects_tampered_helper_seq`（`TEST`；`SRC` journal.py:401-436）。
- 恢复 fail-closed：`test_e1_9_b_recovery.py` R04 同 key 不同 payload 结果冲突、`test_e1_9_c_integration.py` 四字段核对与 C2-C2 Store 缺失场景（`TEST`；`SRC` :694-745, :988-996）。

**覆盖缺口（`TODO`）**：
- **读取侧 operation 级身份检查无任何测试**（`authorize_read` 只测"映射有键"）；
- **三路径身份比较**（含路径 A 短路点）无测试；
- **Store/State 归属字段**与跨 executor operation_id 冲突无测试；
- **Executor 公钥注册表 key_id / 轮换 / 撤销 / 双方指纹不一致**无测试（Allocation 侧 V3 覆盖不能替代）；
- **真实多账户 OS 身份与 ACL 跨账户拒绝**为环境门控、未实测（`DEPLOY-UNKNOWN`）。

### 7.9 新增测试清单
| 编号 | 测试 | 证据 |
| --- | --- | --- |
| T-A1 | 读取侧 caller executor_id ≠ INTENT.executor_id → `READ_FORBIDDEN`（operation 级） | TODO |
| T-A2 | 三路径各自身份检查（含路径 A 短路点）拒绝越权 | TODO |
| T-A3 | 单值映射 vs 多值白名单 vs 共用账户的授权差异 | TODO（单值已有 I01-I03 部分覆盖） |
| T-B1 | executions/e1c_status 归属字段约束与跨 executor operation_id 冲突 | TODO |
| T-B2 | 历史行无归属 → fail closed；回填后正常 | TODO |
| T-C1 | key_id 选公钥、轮换历史 Receipt、撤销/未知/缺失 key fail closed | TODO（Allocation 侧 V3_05 有类似但不覆盖 Executor） |
| T-C2 | Service/Executor 注册表指纹不一致 fail closed | TODO |
| T-E1 | 三路径统一检查矩阵逐格覆盖；路径 A 省略条件的四分支 | TODO |
| T-F1 | 配置漂移（重启/迁移/旧密钥丢失）恢复或 fail closed | TODO |

### 7.10 安全失败码建议（汇总）
`OS_IDENTITY_UNAVAILABLE`、`NO_EXECUTOR_MAPPING`、`EXECUTOR_NOT_AUTHORIZED`、`READ_FORBIDDEN`、`CALLER_INTENT_MISMATCH`、`PATH_A_TRUST_STALE`、`EXECUTOR_OWNERSHIP_CONFLICT`、`LEGACY_OWNERSHIP_UNKNOWN`、`RECONCILIATION_EXECUTOR_MISMATCH`、`EXECUTOR_KEY_ID_UNKNOWN`、`EXECUTOR_KEY_REVOKED`、`EXECUTOR_KEY_MISSING_HISTORY`、`TRUST_CONFIG_MISMATCH`。
所有失败码统一 fail closed：**不 Dispatch、不签 Receipt、不追加 RESULT、不推进游标、不写本地状态**。

### 7.11 后续实现顺序与依赖
```
1. R-B Schema 归属字段 + 迁移（基础设施，无外部依赖）
        ↓
2. R-C 公钥注册表 + key_id 凭证演进（依赖：配置分发机制）
        ↓
3. R-A2 身份绑定（依赖：R-B 归属值来源、R-C 注册表指纹）
        ↓
4. 三路径统一检查点（依赖：R-A2 + R-B + R-C 全部到位）
        ↓
5. 三路径集成审计 + T-A..T-F 全量测试
```
依赖理由：R-A2 的归属值需 R-B 字段承接，caller↔INTENT 比对需 R-C 注册表确定可信 key；统一检查点须三项齐备才有意义。顺序按"身份→归属→密钥"的依赖链排布（用户建议顺序），实为"归属→密钥→身份→统一"以满足实际数据依赖。

---

## 8. 已解决 / 未解决 DEPLOY-UNKNOWN 汇总

| 项 | 状态 | 说明 |
| --- | --- | --- |
| OS 身份 → executor_id 是否生产单值 | `DEPLOY-UNKNOWN` | 阻塞 R-A2 上线验收；生成器单元素非运行时约束 |
| 多 Executor 是否共用 OS 账户 | `DEPLOY-UNKNOWN` | 若为是，A2-1 前提破裂，需升级 A2-2 |
| ACL 是否实际执行并生效 | `DEPLOY-UNKNOWN` | 未配置时仅警告；跨账户拒绝未实测 |
| 每实例 Journal/Store 独立路径 | `DEPLOY-UNKNOWN` | 仓库无生产配置文件 |
| DB 恢复/备份责任方与流程 | `DEPLOY-UNKNOWN` | 阻塞身份/密钥一致性验收 |
| Receipt 公钥由谁登记/分发 | `DEPLOY-UNKNOWN`（设计已冻结） | 责任方须部署方书面确认 |
| 历史 Receipt 默认 key / 归档 | `DEPLOY-UNKNOWN` | 影响 R-C 迁移策略 |

---

## 9. 研究路线与边界（任务 10）

- **M2 是当前工程基线**：本阶段所有契约围绕 M2（独立 Journal + 独立 Store）设计，服务于当前原型的 R-A2/R-B/R-C 阻断问题。
- **M5 仍是长期 IAM 架构候选**：D1-R1 的 M5（私有恢复域 + 全局协调审计层）方向完整保留，本阶段未否定、未删除；全局多 Agent 预算协调与私有恢复域的关系留待后续设计（D3 及之后）。
- **本阶段不实现**全局预算协调层、不设计完整 Web 页面；Web 管理平台仍属 IAM 总体交付范围，后续应通过可信后端 API 接入身份、授权、预算与审计机制，不得由前端直接持有信任根。
- **不放弃 D1-R1 的 M3-A/M3-C 研究**：本阶段以 M2 为工程选择不等于判定 M3-A/M5 架构不可行。

---

## 10. 边界声明

- 本阶段为**设计冻结**：未修改任何生产代码、测试、Schema、配置、ACL 脚本；未运行任何测试或部署实验；未实现 R-A2/R-B/R-C。
- 所有结论标注证据类型（`SRC`/`TEST`/`ARCH`/`DESIGN-OPTION`/`DEPLOY-UNKNOWN`/`TODO`）；**架构推导未动态复现**，不声称任何身份攻击或恢复路径行为已在真实部署中实测、阻断或通过。
- 不声称 M2 已在真实多账户环境验证；不声称 ACL 已生效、跨账户拒绝已实测；不声称 R-A2/R-B/R-C 已实现；不声称 H1′ 已解除。
- 不把测试通过描述为形式化安全证明；不声称跨存储原子性、exactly-once、匿名性或 ZK 性质。
- "配置文件内容正确"不等于"配置来源可信"——根信任在部署方（§6.1）。
- C2-D 的历史 Snapshot 内容完整性与本阶段的身份/归属/密钥信任是**不同维度**，互不替代。
- 未重写或删除 D1/D1-R1 的有效结论；未扩大到 D3 或 IAM 全局协调层实现。
- 本阶段到此停止，等待独立审查；通过后再进入 R-A2/R-B/R-C 实现任务包，不自动进入实现阶段。

---

**本阶段停止声明：B1-4.6-C2-C3-D2 — 身份、Store 归属与密钥信任设计契约完成，等待独立审查；未实现、未部署、未进入实现阶段。**
