# B1-4.6-C2-C3-D1 — Deployment Model Design（C2 部署模型设计）

**阶段类型**：设计阶段（只做架构研究、方案比较与安全边界分析，**不进入代码实现**）
**基线 commit**：`37057e66c8ed9bc5c8a97c0196b6053b44ed487d`
**目标分支**：`p2-5-1-c-2-c3-design-audit`（本阶段从基线创建独立任务分支 `p2-5-1-c-2-c3-d1-deployment-model-design`）
**唯一新增文件**：`docs/research/B2-3-1-B1-4-6-C2-C3-deployment-model-design.md`
**前置资料**：`B2-3-1-B1-4-6-C2-C3-design-audit.md`（R-A2/R-B/R-C 与三路径身份校验）、`B2-3-1-B1-4-6-C2-C3-deployment-facts.md`（部署拓扑与信任边界，含 R1 修订）

> 本阶段**不修改**生产代码、测试、Schema、配置或脚本；**不实现** R-A2/R-B/R-C；**不运行**任何测试；**不声称**真实部署环境已验证；**不把**候选架构写成已完成功能；**不把**测试通过描述为形式化安全证明。
> 本阶段提交的设计建议**不代表**部署模型已获最终冻结批准。D1 完成后需由用户独立审查，再决定是否冻结并进入 D2。

## 证据来源标记（每项结论均标注）

| 标记 | 含义 |
| --- | --- |
| `SRC` | 源码已实现（当前 BASE 直接可读，文件+函数+行号） |
| `AUDIT` | 前置审计已确认（C2-C3 Design Audit / Deployment Facts） |
| `ARCH` | 架构推导（基于源码/审计的结构性推论，未动态复现） |
| `TODO` | 尚待实现（当前代码与配置均不具备） |
| `DEPLOY-UNKNOWN` | 尚待真实部署验证（仓库无法确定，需部署方书面确认） |

---

## 0. 执行摘要（先看这里）

**推荐结论（建议，非冻结）**：

1. **目标模型建议采用 M2（多 Executor、独立 Journal、独立 Store），并在代码层补齐 R-A2/R-B/R-C**。理由：它是唯一在当前代码结构下"安全边界清晰、且无需重构 Journal 全局链/游标模型"即可正面支持多 Executor 的模型。每个 Journal Service 配置本就是"一配置 / 一 pipe / 一 DB / 一幂等库 / 一密钥"（`SRC`，journal_service_config.py:49-56），天然可按 Executor 实例化。

2. **不推荐直接采用 M3（多 Executor、共享 Journal、独立 Store）作为 D2 目标**——这是本报告最重要的发现。共享 Journal 的**全局哈希链 + 单一全局游标**与"每个 Executor 各自独立恢复"存在**结构性活性冲突**：任何一个 Executor 因其他 Executor 推进全局 head 而落后时，其 Replay 会遍历到其他 Executor 的 RESULT 并 fail closed，导致该 Executor **永久无法追上游标、无法执行新操作**。这**不是**"加一个 executor_id 过滤条件"能解决的——过滤会破坏 seq 连续性、prev_digest 链、checkpoint 绑定与全局游标语义（详见 §7）。

3. **不推荐 M4（共享 Journal + 共享 Store）**：归属、游标、并发、operation_id 全局唯一性四重风险叠加，当前事务模型不足以支撑。

4. **M1（单 Executor）仅作单实例降级基线，不作为目标**：按用户明确原则，不为简化实现而牺牲多 Agent 场景。

5. **无论选择哪个模型，部署隔离都不能替代代码保证**：`authorize_read` 不绑定 executor_id、Store/State 无归属列、客户端单一 `_pubkey`——这三项在 M1/M2 的独立部署下仍然存在，只是被部署边界掩盖（`SRC`+`ARCH`）。

**关键安全假设**（推荐模型成立的前提）：每个 Executor 有独立 OS 身份且可单值映射到 executor_id；每个 Executor 独占自己的 Journal Service 实例与 Store 文件；部署方实际执行 ACL 且 `journal_service_sid` 为必填 fail-closed；历史 Snapshot 与公钥注册表由部署方可信分发。以上均为 `DEPLOY-UNKNOWN`，须在 D2 前书面冻结。

---

## 1. 当前原型能力与真实部署能力的区别

| 能力 | 当前原型（仓库可证） | 真实部署（仓库不可证） | 证据 |
| --- | --- | --- | --- |
| Journal Service 进程 | 有独立进程入口 `journal_service_main.py`，生产恒为 OS-backed（impersonation），`require_os_backed=True` | 实际启动几个实例、以哪个 OS 账户运行、是否多 Executor 共用 | `SRC` 入口；实例拓扑 `DEPLOY-UNKNOWN`（A3/B7，deployment-facts §2/§3） |
| 一套服务配置 | 一配置 = 一 pipe + 一 Journal DB + 一幂等 DB + 一 Ed25519 密钥 + 一组 allowed SIDs | 生产配置文件不在版本控制；生成器只产单元素映射，非运行时约束 | `SRC` journal_service_config.py:49-56；A6/B1 |
| 恢复编排器装配 | `JournalBackedExecutor` 在 `src/` **零构造点**，仅测试夹具构造 | 生产 Executor 如何加载配置、注入 store/client/公钥/state | `SRC` A9；deployment-facts §2.1 A9 |
| OS 身份 → executor_id | 结构为 `Mapping[str, frozenset[str]]`，**一个 OS 身份可映射多个 executor_id** | 生产实际单值还是白名单多值 | `SRC` journal_service_config.py:55；D-2 `DEPLOY-UNKNOWN` |
| 写入授权 | claim → OS 映射授权 → 与 signed INTENT 一致 → 按注册表公钥验 Receipt（闭环） | — | `SRC` journal_identity.py:302-323、journal_service.py:154-220 |
| 读取/恢复授权 | `authorize_read` 只确认 OS 身份在映射表有键、**返回 None、不绑定 executor_id、无 operation 级过滤** | — | `SRC` journal_identity.py:325-333、journal_service.py:272-333 |
| ExecutionStore 归属 | `executions` 与 `e1c_status` 均无 executor_id 列；`e1c_meta` 是全局游标；state 与 store 强制同库 | Store 由谁创建/注入/备份/恢复 | `SRC` execution_store.py:31-35、journal_backed_executor.py:103-122/663-678；D-5 `DEPLOY-UNKNOWN` |
| 客户端验签 | 单一 `_pubkey`，不按 executor_id 查注册表 | 客户端公钥是否来自可信注册表、是否支持轮换 | `SRC` journal_backed_executor.py:663-688/891-895/988-992；D-6 `DEPLOY-UNKNOWN` |
| ACL 隔离 | 脚本 DACL = 服务账户 + SYSTEM(`S-1-5-18`) + Administrators(`S-1-5-32-544`) FullControl，显式 DENY Executor 账户 | 脚本是否已执行、`journal_service_sid` 是否必填、跨账户拒绝是否实测 | `SRC` setup_journal_service_acl.ps1:50-61；`journal_service_sid` 未配置仅警告；D-4 `DEPLOY-UNKNOWN` |
| 历史信任 | C2-D：Snapshot `snapshot_id = canonical_digest("agent-allocation-trust-snapshot-v1", S_body)`，内容寻址绑定 | 历史 Snapshot/Journal DB 归档与可用性责任方 | `SRC` allocation_snapshot.py:5/127-166；D-8 `DEPLOY-UNKNOWN` |

**结论**：仓库能证明的是"组件能力齐全、单实例闭环成立"；**不能证明**任何具体生产拓扑。D9 的多 Gateway 事实只属预算层，与 C2 无装配连接（`AUDIT`，deployment-facts §7）。

---

## 2. 决定模型可行性的源码机制（关键证据链）

以下四组机制共同决定"共享 Journal 是否可行"，是 §3–§7 分析的基础：

1. **Journal 是单一全局哈希链**：权威 seq、`prev_digest`、`checkpoint_digest = canonical_digest("e1-journal-checkpoint-v1", {seq, journal_head_digest})`；每个 seq 恰有一个 checkpoint（`SRC`，journal.py:55-60/120-122/439-445）。

2. **读取接口无 executor 隔离**：`entries_from(seq)` 读取全部行、逐条验签后按**全局 signed seq** 过滤 `seq >= 起点`，**无 executor_id 参数**；`get_entry` 只按 `(operation_id, phase)` 取；五个读方法全部只做 `authorize_read`（`SRC`，journal.py:497-518、journal_service.py:272-333）。

3. **判定与 Replay 以全局游标为准**：`judge_g2_state` 比较 `local_seq` 处的 checkpoint 与权威**同 seq** checkpoint；`local_seq < head_seq` → `LOCAL_STATE_BEHIND`（`SRC`，journal_backed_executor.py:275-306）。`_replay_behind` 从 `local_seq+1` 逐条遍历**所有** entry，要求 seq 连续（:868）、prev_digest 链完整（:870）、checkpoint/entry digest 匹配（:872-874），**每条 RESULT 都做 Store 核对**（:902-905），任一失败整 `write_transaction` 回滚（`SRC`，:848-921）。

4. **Store 与游标同库、无归属**：`e1c_meta` 存**单一** `last_applied_seq` / `last_checkpoint_digest`；`E1CLocalState` 与 `ExecutionStore` 强制同一 SQLite 文件（`A1_DB_MISMATCH`）；两 schema 均无 executor_id；`set_sync` 禁止游标回退（`SRC`，journal_backed_executor.py:103-122/203-266/663-678、execution_store.py:31-35）。

5. **三路径的验签与核对**：`recover_result_from_entry` 用调用方注入的**单一** `executor_public_key` 验 Receipt，`intent_executor_id` 取自 entry 自述（由服务端 entry 签名覆盖），不比较当前进程身份（`SRC`，:314-367）。路径 A（:965-979）仍执行四字段核对但本次不验签；路径 B（:981-1008）先验 RESULT 再核对 Store；Replay（:848-921）逐条核对。三路径均无身份归属比较（`AUDIT`，design-audit §6）。

---

## 3. 四种部署模型与架构图

### 3.1 M1：单 Executor、独立 Journal、独立 Store

一个 Executor 对应一个 OS 身份、一套 Journal Service/DB/密钥、一个 ExecutionStore。

```mermaid
flowchart LR
    subgraph EX1["OS 账户 A（单值映射 exec-1）"]
        E1["Executor 进程 exec-1"]
        O1["JournalBackedExecutor"]
        S1["ExecutionStore + E1CLocalState<br/>同一 SQLite（exec-1 独占）"]
        E1 --> O1 --> S1
    end
    J1["Journal Service 实例<br/>pipe-1 / DB-1 / 幂等库-1 / key-1"]
    O1 -->|JournalClient claim=exec-1| J1
    J1 -.->|ACL: DENY OS账户A| SEC["私钥/配置/DB"]
```

- 身份隔离：一个 OS 身份 → 一个 executor_id（`ARCH`；当前 `frozenset[str]` 允许单值配置）。
- Journal：单链、单游标，只被 exec-1 推进，Replay 只遇到自己的 RESULT（`ARCH`）。
- Store 归属：独占文件，部署绑定；但 schema 无归属列（`SRC`）。

### 3.2 M2：多 Executor、独立 Journal、独立 Store（推荐候选）

每个 Executor 各自一套 Journal Service 进程 + DB + 密钥 + Store + OS 身份，彼此不共享。

```mermaid
flowchart TB
    subgraph X1["OS 账户 A → exec-1"]
        E1["Executor exec-1"] --> O1["JBE"] --> ST1["Store-1 + 游标-1"]
        O1 -->|client| JS1["Journal Svc-1<br/>pipe-1/DB-1/key-1"]
    end
    subgraph X2["OS 账户 B → exec-2"]
        E2["Executor exec-2"] --> O2["JBE"] --> ST2["Store-2 + 游标-2"]
        O2 -->|client| JS2["Journal Svc-2<br/>pipe-2/DB-2/key-2"]
    end
    JS1 -.-> ACL1["ACL: 服务账户+SYSTEM+Admins<br/>DENY 各自 Executor 账户"]
    JS2 -.-> ACL2["ACL: 服务账户+SYSTEM+Admins<br/>DENY 各自 Executor 账户"]
    note["无共享账本：跨 Executor 协作需上层编排"]
```

- 身份隔离：每 Executor 独立 OS 身份、独立映射、独立密钥（`ARCH`）。
- Journal：每实例独立链、独立游标，Replay 只看本 Executor 历史（`ARCH`）。
- 代价：N 个 Executor = N 套服务进程/DB/密钥/ACL 配置；无共享账本（`ARCH`）。

### 3.3 M3：多 Executor、共享 Journal、独立 Store（重点候选，**不预设可行**）

多个 Executor 连同一 Journal Service，共享一条 Journal 链与全局游标，各自独立 Store。

```mermaid
flowchart TB
    subgraph X1["OS 账户 A → exec-1"]
        E1["Executor exec-1"] --> O1["JBE-1"] --> ST1["Store-1 + 共享游标读取"]
    end
    subgraph X2["OS 账户 B → exec-2"]
        E2["Executor exec-2"] --> O2["JBE-2"] --> ST2["Store-2 + 共享游标读取"]
    end
    JS["唯一 Journal Service<br/>pipe / DB / 幂等库 / key<br/>单一全局链 seq + 全局 checkpoint"]
    O1 -->|client claim=exec-1| JS
    O2 -->|client claim=exec-2| JS
    JS --> G["authorize_read 仅查 OS 身份有键<br/>任意已映射身份可读任意 operation RESULT"]
```

- **全局序号/游标语义**：seq 与 checkpoint 是全链唯一的；`e1c_meta.last_applied_seq` 若各自独立则与全局 seq 不同构（见 §7）。
- **跨 Executor 可见性**：读取无 operation/executor 过滤 → A 可读 B 的 INTENT/RESULT（`SRC`）。
- **Replay 遍历**：`entries_from` 全链遍历，遇到所有 Executor 的 RESULT（`SRC`）。
- **验签责任边界**：Journal Entry 由服务端验签（`SRC`，journal.py:497-518）；Receipt 由客户端用单一 `_pubkey` 验（`SRC`）——多 Executor 下 A 无法验 B 的 Receipt。

### 3.4 M4：多 Executor、共享 Journal、共享 Store

所有 Executor 共用 Journal Service 与同一个 ExecutionStore（含同一个 `e1c_meta` 游标）。

```mermaid
flowchart TB
    E1["Executor exec-1"] --> O1["JBE-1"]
    E2["Executor exec-2"] --> O2["JBE-2"]
    O1 --> ST["共享 ExecutionStore + E1CLocalState<br/>executions 无 executor_id<br/>e1c_meta 单一全局游标"]
    O2 --> ST
    O1 --> JS["唯一 Journal Service（全局链）"]
    O2 --> JS
```

- operation_id 全局唯一性：主键 `operation_id`，无跨 Executor 唯一性保证机制（`SRC`）。
- Store 归属：无归属列，共享后无法区分记录属于谁（`SRC`）。
- 并发：SQLite `write_transaction` 串行化，但多**进程**并发共享未实测（`AUDIT`，deployment-facts C6）。
- 同一 op 由不同 Executor 恢复、游标共享、fail-closed 回滚互相影响（见 §6）。

---

## 4. 六个维度的安全分析

### 4.1 维度一：OS 身份与 Executor 身份

| 模型 | 是否一一对应 | 是否允许一对多 | 谁认证/授权/持久化 |
| --- | --- | --- | --- |
| M1 | 是（部署约束） | 否 | transport 认证 OS 身份；写入 `authorize` 授权；映射在 `ServiceConfig` 部署期固定（`SRC`） |
| M2 | 是（每实例单值） | 否（推荐单值；多值需白名单） | 同 M1，每 Executor 一份配置（`ARCH`） |
| M3 | 否（共享服务可多值） | 是，`frozenset[str]` 已支持 | 写入侧 claim 授权；**读取侧无 executor 语义**（`SRC` identity:302-333） |
| M4 | 否 | 是 | 同 M3，且 Store 侧也无归属（`SRC`） |

- 认证来源：OS 身份由 Named Pipe 客户端安全上下文取得，生产恒为 impersonation（`SRC`，journal_identity.py:211-243/283-293）。
- 缺口：`authorize` 只验证 claim ∈ allowed 集合，不保证唯一；`authorize_read` 完全不绑定 executor（`SRC`）。
- 结论：R-A2 在任何模型下都不能仅凭"单一 OS 身份"成立；M1/M2 可由"单值部署 + 代码检查点"达成，M3/M4 必须显式设计白名单内跨 Executor 恢复的合法性边界（`AUDIT`+`ARCH`）。

### 4.2 维度二：Journal 访问边界

| 模型 | 能否读整个 Journal | 是否需按 executor_id 过滤 | 服务端如何证明有权读指定 op |
| --- | --- | --- | --- |
| M1 | 能（单 Executor 私有，等价于只读自己） | 不需要（内容即自己的） | 当前**不能**证明；靠部署独占（`SRC`+`ARCH`） |
| M2 | 能（但每实例只含本 Executor 数据） | 不需要 | 当前**不能**；靠实例隔离（`ARCH`） |
| M3 | **能，且包含其他 Executor 的 INTENT/RESULT** | **需要，但加过滤会破坏链语义（§7）** | **当前不能**：`authorize_read` 只查映射有键（`SRC`） |
| M4 | 能 | 需要 | 当前不能（`SRC`） |

- `get_entry` / `get_entries_from` / `get_head` / `get_checkpoint` / `verify_integrity` 一律 `authorize_read`（`SRC`，journal_service.py:272-333）。
- 隐私边界：M3/M4 下 A 可读 B 的 RESULT 内容与 Receipt（`ARCH`），这是与"只读授权"不同的 confidentially 问题。
- 结论：M3/M4 必须在服务端实现 operation/executor 级读取授权过滤，且该过滤必须与链完整性模型一致（见 §7）——`TODO`。

### 4.3 维度三：ExecutionStore 归属

| 模型 | 是否需 executor_id 持久化字段 | 是否需数据库级隔离 | 历史数据迁移/验证 |
| --- | --- | --- | --- |
| M1 | 可省（部署独占），但代码验证仍缺 | 独占文件 | 无需归属迁移；仍须验证四字段内容（`SRC`） |
| M2 | 可省（每实例独占），建议加归属列作为代码保证 | 独立文件（推荐） | 同 M1 |
| M3 | **必须**（独立 Store 但共享 journal 引用，需证明记录属于本 Executor） | 文件独立 + 归属列双重 | 历史行回填 executor_id；不可回填者 fail closed（`TODO`） |
| M4 | **必须** | 无法文件隔离，只能靠归属列 + 权限 | 全量归属回填/校验（`TODO`） |

- 当前 schema 无归属列；`e1c_meta` 全局游标与 store 同库（`SRC`）。
- 结论：R-B 在 M1/M2 可由部署降低风险但不能省代码检查；M3/M4 必须持久化归属并覆盖 `e1c_meta`（`AUDIT`+`ARCH`）。

### 4.4 维度四：密钥与 Receipt 验证

| 模型 | 公钥可信注册 | 轮换/历史密钥 | Entry 签名 vs Receipt 签名 |
| --- | --- | --- | --- |
| M1 | 服务端注册表已有；客户端单一 `_pubkey` 等价于该 Executor 公钥 | 未实现（`SRC`） | 域不同、密钥不同、位置不同（`AUDIT` design-audit §5.4） |
| M2 | 每实例一份注册表；客户端单一 `_pubkey` 仍须证明"属于本 Executor" | 未实现 | 同 M1 |
| M3 | **必须**按 executor_id 选公钥的可信注册表（客户端） | 必须设计（多 Executor 历史 Receipt 需历史密钥） | 客户端须按 entry.executor_id 选公钥验 Receipt（`TODO`） |
| M4 | 同 M3，且更依赖轮换 | 同 M3 | 同 M3 |

- Journal Entry 签名域 `e1-journal-entry-sign-v1`，含 executor_id，由服务端验后返回（`SRC`，journal.py:92/99-111/497-518）；Receipt 由 executor 私钥签、客户端验（`SRC`）。
- 客户端不直接验 `entry_signature`，信赖"服务端返回前已验签"（`AUDIT`）。
- 结论：R-C 的客户端注册表 + 轮换在 M3/M4 是必需项；在 M1/M2 仍需证明单一 `_pubkey` 的来源可信（`AUDIT`+`ARCH`）。

### 4.5 维度五：三条恢复路径

| 模型 | 路径 A 幂等命中 | 路径 B Journal 恢复 | 路径 C Replay |
| --- | --- | --- | --- |
| M1 | 独占库命中即自己的 op；仍无身份比较 | 单链单游标，验签可用单一 `_pubkey` | 只遍历自己的 RESULT，可完成（`ARCH`） |
| M2 | 同 M1（每实例独占） | 同 M1 | 同 M1 |
| M3 | 共享 Journal 不直接影响 A；但若 Store 也共享则命中跨 Executor 状态 | 可读到 B 的 RESULT；单一 `_pubkey` 验不了；Store 无对应行 → fail closed | **核心故障**：遇 B 的 RESULT → 验签/Store 核对失败 → 整事务回滚 → 无法追上全局游标（§7） |
| M4 | 命中跨 Executor 共享状态，无归属 | 同 M3 且 Store 也共享 | 同 M3，且游标共享、回滚影响所有 Executor |

- 三路径统一检查点必须覆盖路径 A 短路点（`:979` return 前），否则身份检查被绕过（`AUDIT` design-audit §9-5）。
- 结论：M3/M4 的 Replay 存在结构性故障；M1/M2 的 Replay 在当前代码下可正常工作（`ARCH`）。

### 4.6 维度六：生命周期与故障恢复

| 事件 | M1/M2 | M3/M4 |
| --- | --- | --- |
| Executor 重启 | 本地游标落后于本实例 Journal head → Replay 自己的历史 → 恢复（`ARCH`） | 落后于**全局** head → Replay 遇他人 RESULT → fail closed（§7） |
| Journal Service 重启 | 启动全前缀 `verify_integrity`，失败拒绝服务（`SRC`） | 同左，但链含所有 Executor 数据 |
| 数据库回滚/丢失 | 本实例前缀可校验；`ROLLBACK_SUSPECTED` fail closed（`SRC`） | 全局前缀校验，任一 Executor 数据损坏影响全体 |
| Store 备份/迁移 | 独占文件，需与游标一致备份（`DEPLOY-UNKNOWN`） | 共享时备份需保证归属与游标一致，难度高（`ARCH`） |
| 历史 Snapshot/密钥可用性 | C2-D 内容绑定已解决 Snapshot 完整性；密钥轮换未实现（`SRC`） | 同左，且多 Executor 历史 Receipt 需历史密钥可用（`TODO`） |

- 无跨存储原子事务：Store 与 Journal 是 Saga 窗口（`SRC`，execution_store.py:54-76）；任何模型都不能声称跨存储原子性。
- 结论：M1/M2 的故障域按 Executor 隔离；M3/M4 的故障域耦合，任一 Executor 的问题可能传播（`ARCH`）。

---

## 5. R-A2 / R-B / R-C 对照矩阵（逐模型）

> 判定口径：R-A2 = 当前恢复者与目标 Executor 身份绑定；R-B = ExecutionStore 归属可信绑定；R-C = 客户端恢复时 Executor 公钥可信绑定。
> 三项是**不同安全属性**，不存在"任选其一即完整"（`AUDIT` design-audit §2/§14.5）。

### 5.1 R-A2（恢复者身份绑定）

| 模型 | 不可缺少的机制 | 可由部署隔离实现 | 必须由代码/协议保证 | 不可互相替代 | 对三路径的影响 |
| --- | --- | --- | --- | --- | --- |
| M1 | 一个可信来源把当前恢复进程绑定到唯一 executor_id，写入前与目标 INTENT executor_id 比较 | 单 OS 身份单值映射可缩小范围，但不能代替"当前进程身份"证明 | 恢复写入前的身份比较检查点（含路径 A 短路点） | OS 身份 ≠ 单一公钥 ≠ 字段相等 | 三路径均需插入同一检查点 |
| M2 | 同上，每实例一份单值映射 | 实例隔离 + ACL 可排除跨 Executor 可见性 | 同上 | 同上 | 同上；实例隔离仅降低风险，不消除检查点 |
| M3 | 白名单内"当前进程 → 可恢复 executor 集合"的来源 + operation 级读取授权 | 无（共享 Journal 无法靠部署隔离读取边界） | 服务端读取授权过滤 + 三路径身份比较 | 不能仅凭共享服务的 OS 身份判定 | 路径 B/C 直接暴露；路径 A 幂等短路仍需覆盖 |
| M4 | 同 M3，另加 Store 共享下的恢复者归属 | 无 | 同 M3 + 归属校验 | 同上 | 三路径全部暴露，且回滚互相影响 |

### 5.2 R-B（Store 归属绑定）

| 模型 | 不可缺少的机制 | 可由部署隔离实现 | 必须由代码/协议保证 | 不可互相替代 | 对三路径的影响 |
| --- | --- | --- | --- | --- | --- |
| M1 | Store 记录与 executor 的可信绑定（持久化列或部署绑定） | 独占文件 + A1 同库锁可大幅降低风险 | 四字段内容核对（已有）+ "这个文件属于谁"的可信验证 | 字段相等/同库不证明归属 | 路径 A/B/C 的 Store 核对均需归属维度 |
| M2 | 同上，每实例独占 | 独立文件（推荐）；仍是配置事实非代码事实 | 同上 | 同上 | 同上 |
| M3 | 持久化 executor_id 列 + 覆盖 `e1c_meta` 游标 | Store 文件独立，但 Journal 共享无法隔离归属 | 归属列 + 历史行回填/不可回填 fail closed | 不能靠"executor_id 相同"或"文件不同"推断 | Replay 必须先过滤归属再核对，见 §7 |
| M4 | 同 M3，且需全局 operation_id 唯一性 | 无 | 归属列 + 唯一性约束 + 并发控制 | 同上 | 三路径全暴露；共享游标使回滚影响全体 |

### 5.3 R-C（客户端验签公钥绑定）

| 模型 | 不可缺少的机制 | 可由部署隔离实现 | 必须由代码/协议保证 | 不可互相替代 | 对三路径的影响 |
| --- | --- | --- | --- | --- | --- |
| M1 | 证明单一 `_pubkey` 属于本 Executor 的可信来源 | 独占实例可把单一公钥等同于该 Executor | 公钥来源可信装载（当前为普通构造参数） | 验签通过 ≠ 公钥属于该 executor | 路径 B/C 验签需可信公钥；路径 A 本次不验签 |
| M2 | 每实例单一公钥 + 可信装载 | 同 M1 | 同上 | 同上 | 同上 |
| M3 | 客户端 executor_id → 公钥注册表，按 `entry.executor_id` 选公钥；历史密钥 | 无 | 注册表 + 轮换/历史密钥机制 | 单一 `_pubkey` 无法验他人 Receipt | Replay 读他人 RESULT 时按 entry.executor_id 选公钥（`TODO`） |
| M4 | 同 M3 | 无 | 同 M3 | 同上 | 同上 |

### 5.4 三项不可互相替代（承接 `AUDIT`）

- R-A2 证明"当前 op 是我的/我有权恢复"；R-B 证明"这个 Store 是我的"；R-C 解决"用哪把公钥验 Receipt"。
- 服务端写入授权（L2）只覆盖写入，不覆盖读取/恢复（`SRC`，journal_service.py:154-220 vs 272-333）。
- Journal 链完整性（L1）只证明账本未被篡改，不证明当前进程身份（`AUDIT`）。
- C2-D 的 Snapshot 内容绑定（`SRC`，allocation_snapshot.py:5/127-166）只证明历史 Snapshot 内容完整，**不**证明恢复者身份或 Store 归属。

---

## 6. 三条恢复路径的影响分析（逐模型）

### 6.1 路径 A：本地幂等命中

- 当前行为：`get_status` 命中 → 仍执行 `_reconcile_existing_record` 四字段核对 → `:979` 直接返回原 Receipt，**本次不调用 Receipt 验签、不比较当前进程身份**（`SRC`，:965-979）。
- M1/M2：独占库命中即本 Executor 的 op；四字段核对保证内容一致，但身份检查仍缺（`ARCH`）。
- M3/M4：若 Store 也共享，命中可能落到其他 Executor 的本地状态；即便 Store 独立，路径 A 不验证身份的问题不变（`ARCH`）。
- **统一检查点要求**：任何 R-A2 检查点必须放在 `:979` return **之前**，否则幂等短路会绕过身份检查（`AUDIT` design-audit §9-5）。

### 6.2 路径 B：local is None，从 Journal RESULT 恢复

- 当前行为：先 `get_entry(RESULT)` → `recover_result_from_entry`（单一 `_pubkey` 验签，`intent_executor_id` 取自 entry 自述）→ `_reconcile_recovered_with_store`（Store 行缺失/不一致 fail closed，不 INSERT/`restore_completed`/Dispatch/重签/推进游标）（`SRC`，:981-1008/747-818）。
- M1/M2：单链单游标，RESULT 必属本 Executor，单一 `_pubkey` 可用；恢复可完成（`ARCH`）。
- M3：`get_entry(operation_id=op)` 按 op 取，若 op 是本 Executor 的则取到自己的 RESULT；但**读取接口无 operation 级授权**，A 也可取 B 的 op（`SRC`）。若 A 尝试恢复 B 的 op：单一 `_pubkey` 验 B 的 Receipt 失败，或即使验过、A 的 Store 无该行 → `RECOVERY_STORE_MISSING` fail closed（`ARCH`）。
- M4：同 M3，且共享 Store 可能有该行但归属不明。
- **统一检查点要求**：身份比较须在验签与 Store 核对**之前**，避免"用正确公钥验了别人的 op"。

### 6.3 路径 C：Replay（BEHIND）

- 当前行为：`get_entries_from(local_seq+1)` 全链遍历 → seq 连续 / prev_digest / checkpoint-entry digest / INTENT-before-RESULT / 每条 RESULT 验签 + Store 核对 → 写 `E1CLocalState` → `set_sync`；任一失败整事务回滚（`SRC`，:848-921）。
- M1/M2：链只含本 Executor 数据，Replay 只遇到自己的 RESULT，可完成（`ARCH`）。
- M3/M4：**结构性故障**，见 §7。
- **统一检查点要求**：Replay 是路径 A 的上游输入源，Replay 写入的 local 状态随后走路径 A 直接返回；若 Replay 无身份检查，污染会经路径 A 固化（`AUDIT` design-audit §6.4）。

### 6.4 三路径一致性结论

| 检查项 | 路径 A | 路径 B | 路径 C |
| --- | --- | --- | --- |
| 四字段内容核对 | 有（`SRC`） | 有（`SRC`） | 有（`SRC`） |
| 本次 Receipt 验签 | 无（`SRC`） | 有，单一 `_pubkey`（`SRC`） | 有，单一 `_pubkey`（`SRC`） |
| 当前进程身份比较 | 无（`SRC`） | 无（`SRC`） | 无（`SRC`） |
| Store 归属比较 | 无（`SRC`） | 无（`SRC`） | 无（`SRC`） |
| M3/M4 结构性阻塞 | 否（短路） | 是（取他人 op 时 fail closed） | **是（全局游标卡死）** |

---

## 7. M3 核心冲突深度分析：共享 Journal 的全局 Replay 与全局游标

> 这是任务包特别要求正面回答的问题。结论先行：**M3 在当前 Journal/游标模型下不可行**；"给 Journal 加 `executor_id` 过滤条件"不是有效解法， because 它破坏的是链语义与游标语义，而非只是一个查询条件。

### 7.1 具体失效场景（架构推导，未动态复现）

设 A、B 两个 Executor 共享同一 Journal Service：

1. B 提交 op_B（INTENT seq=K，RESULT seq=K+1），Journal head 推进到 `head_seq = K+1`（`SRC`，journal.py 追加逻辑）。
2. A 的本地 `e1c_meta.last_applied_seq = K-1`（A 上次同步后未跟上）。
3. A 调用 `execute_with_journal(op_A)`：入口 `verify_integrity` 通过 → `judge_g2_state(local_seq=K-1, head_seq=K+1)` 返回 `LOCAL_STATE_BEHIND`（`SRC`，:275-306）→ `_replay_behind(local_seq=K-1, head=K+1)`。
4. Replay 从 `expected_seq = K` 逐条遍历 `entries_from(K)`——这是**全链**遍历，包含 B 的 entry（`SRC`，journal.py:497-518）：
   - seq=K：B 的 INTENT → 加入 `seen_intents`，写入 local status。
   - seq=K+1：B 的 RESULT → `recover_result_from_entry(executor_public_key = A 的 `_pubkey`)`（`SRC`，:891-895）。B 的 Receipt 由 B 私钥签发 → **验签失败** `E1CReceiptInvalid`（`ARCH`）；即使 A 持有 B 公钥并验过，下一步 `_reconcile_recovered_with_store`（:902-905）要求 A 的独立 Store 有 op_B 完成行 → `RECOVERY_STORE_MISSING` fail closed（`SRC`+`ARCH`）。
5. 任一失败使整个 `write_transaction` 回滚，包括此前前缀 entry 的 local status 写入；`set_sync` 不执行（`SRC`，:896-921）。
6. 结果：**A 永远无法通过 Replay 追上全局游标**；由于每次 `execute_with_journal` 入口都先判 BEHIND，A 的任何新操作都被卡在 Replay → A 丧失活性（liveness），而非仅仅"读不到 B 的 op"。

### 7.2 为什么"加 executor_id 过滤"不能直接解决

| 试图过滤的环节 | 破坏的语义 | 证据 |
| --- | --- | --- |
| `entries_from` 只返回 A 的 entry | seq 连续校验失败：`entry["seq"] != expected_seq`。A 的 entry 之间隔着 B 的 seq，跳过即不连续 → `E1CStateDiverged`（:868） | `SRC` |
| 同上 | prev_digest 链断裂：下一条 A entry 的 `prev_digest` 指向被跳过的 B entry 的 `entry_digest` → `E1CStateDiverged`（:870） | `SRC` |
| 同上 | checkpoint 绑定失败：`checkpoint_digest = f(seq, journal_head_digest)`，权威 checkpoint 是**全局链**的函数；A 的子集无法构造出与权威同 seq checkpoint 一致的 digest → `E1CStateDiverged`（:872-874） | `SRC` journal.py:55-60 |
| 过滤后用"A 的逻辑 seq"作游标 | `judge_g2_state` 的前提是"local_seq 处的权威 checkpoint 与本地一致"；逻辑 seq 与全局 seq 不同构，比较失去意义（`ROLLBACK_SUSPECTED` / `LOCAL_STATE_DIVERGED`） | `SRC` :275-306 / `ARCH` |
| 跳过他人 RESULT 的 Store 核对 | 跳过的是"读得到但不落库"的那些 entry；跳过本身需要可信的"该不该由 A 恢复"判定——这是策略/身份问题，不是 `executor_id` 字段相等问题 | `AUDIT`+`ARCH` |

**根因**：Journal 的 seq、prev_digest、checkpoint 都是**全链唯一**的完整性结构（`SRC`），而 Replay 的正确性依赖"逐条应用连续前缀"（`SRC`，:848-921）。共享 Journal 使"全局前缀"与"某 Executor 的应用前缀"不再同一，二者无法用单一 `last_applied_seq` 同时表达（`ARCH`）。

### 7.3 可能的解决方向（均为 `TODO`，不属 D2 可直接落地范围）

| 方向 | 思路 | 代价 | 与本报告推荐的关系 |
| --- | --- | --- | --- |
| F1 每 Executor 独立 Journal（退化为 M2） | 让每个 Executor 只看含自己 entry 的链 | 放弃共享账本 | **即本报告推荐模型** |
| F2 per-executor 逻辑游标 + 全局物理游标双层 | 重新定义 checkpoint 为"per-executor 前缀摘要"，双层游标映射 | 协议级变更；需改 Journal 签名域、checkpoint 定义、Replay 校验、客户端 | 需独立设计阶段，D2 不建议承担 |
| F3 共享 Journal 但共享完整状态（M4） | 所有 Executor 应用全链到同一状态 | 归属/并发/唯一性风险（§4.3/§4.6） | 不推荐 |
| F4 服务端按 executor_id 提供"过滤视图 + 可验证子链证明" | 服务端签发 per-executor 子链摘要，客户端验 | 新协议字段 + 服务端信任扩大 | `TODO`，需独立设计 |

### 7.4 其他 M3 关注点的直接回答

- **一个 Executor 能否读取其他 Executor 的 INTENT/RESULT**：能。`authorize_read` 只查 OS 身份在映射表有键，`get_entry`/`get_entries_from` 无 operation/executor 级过滤（`SRC`）。
- **Replay 是否必须遍历其他 Executor 的历史**：当前实现**必须**（全链连续前缀），这正是 §7.1 故障的根源（`SRC`）。
- **跨 Executor RESULT 的验证/过滤机制**：当前无；单一 `_pubkey` 无法验他人 Receipt；过滤会破坏链语义（`SRC`+`ARCH`）。
- **Journal Entry 验签 vs Receipt 验签责任边界**：Entry 由服务端验签后返回（客户端不直接验 `entry_signature`）；Receipt 由客户端用单一 `_pubkey` 验（`SRC`）。M3 下需按 `entry.executor_id` 选公钥（R-C `TODO`）。
- **单个 Executor 恢复是否影响其他 Executor 游标**：M3 独立 Store 下游标物理独立，A 推进自己的游标不直接改 B 的；但 Replay 遍历全局链，A 被 B 的 entry 卡死，构成**活性影响**（`ARCH`）。M4 共享 Store 下游标物理共享，A 推进直接改变 B 可见的游标（`SRC`）。

---

## 8. 方案比较表与推荐

### 8.1 方案比较表

| 维度 | M1 单/单/单 | M2 多/独/独 | M3 多/共享/独 | M4 多/共享/共享 |
| --- | --- | --- | --- | --- |
| 身份隔离强度 | 强（部署单值） | 强（每实例单值+ACL） | 弱（共享服务多值） | 弱 |
| Journal 读取隔离 | 强（独占） | 强（实例隔离） | **无**（`SRC`） | 无 |
| Store 归属可信度 | 中（部署绑定，代码缺） | 中（部署绑定，代码缺） | 低（需归属列） | 低（需归属列+唯一性） |
| 恢复路径一致性 | 可工作，身份检查缺 | 可工作，身份检查缺 | **结构性阻塞**（§7） | 结构性阻塞+回滚耦合 |
| 并发与扩展能力 | 无扩展 | 可扩展（N 实例） | 共享账本但活性故障 | 高并发风险未实测 |
| 密钥管理复杂度 | 低 | 中（N 套密钥） | 高（注册表+轮换） | 高 |
| 实现成本 | 最低 | 中 | 高（协议级） | 最高 |
| 测试成本 | 低 | 中 | 高（多 Executor 组合） | 最高 |
| 部署运维复杂度 | 低 | 中高（N 套服务） | 中 | 中 |
| 多 Agent 支持 | **不支持** | **支持** | 支持但当前不可行 | 支持但风险高 |

### 8.2 推荐模型与理由

**推荐：M2（多 Executor、独立 Journal、独立 Store），代码层同步补齐 R-A2/R-B/R-C。**

- **为什么选它**：
  1. 与当前代码结构兼容——"一配置一 pipe 一 DB 一密钥"（`SRC`）天然按 Executor 实例化，无需重构 Journal 链/游标（`ARCH`）。
  2. Replay 只遍历本 Executor 历史，不触发 §7 的全局游标冲突（`ARCH`）。
  3. 正面支持多 Executor，符合"不牺牲多 Agent 场景"的原则（`ARCH`）。
  4. 故障域按 Executor 隔离，一个 Executor 的损坏不传播（`ARCH`）。
- **放弃其他模型的原因**：M1 不支持多 Agent；M3 有结构性活性故障且不能靠过滤字段解决（§7）；M4 风险叠加且不比 M2 带来明确收益（`ARCH`）。
- **依赖的安全假设**：每 Executor 独立 OS 身份且单值映射；每实例独占 Journal/Store；ACL 实际执行且 `journal_service_sid` fail-closed 必填；公钥注册表与历史 Snapshot 由部署方可信分发——**全部 `DEPLOY-UNKNOWN`，须在 D2 前冻结**（承接 deployment-facts §9 D-1..D-8）。
- **留作后续扩展**：共享账本协作（M3/F2/F4）作为独立设计阶段；密钥轮换；跨 Executor 编排。
- **当前架构无法解决的风险**：跨存储原子性（Saga 窗口，`SRC`）；H1′ 归属语义（历史 Store 回填不可靠）；真实跨账户 ACL 拒绝未实测（`AUDIT`）。

### 8.3 部署隔离安全性 vs 代码安全性（必须区分）

| 安全属性 | 部署隔离提供（M1/M2） | 代码本身提供（任何模型都必须） |
| --- | --- | --- |
| 跨 Executor RESULT 不可见 | 独立实例 + 文件隔离（`ARCH`） | `authorize_read` 的 operation/executor 级过滤（`TODO`） |
| "这个 Store 属于本 Executor" | 独占文件（配置事实，`DEPLOY-UNKNOWN`） | executor_id 归属列 + 三路径归属校验（`TODO`） |
| "用对公钥验 Receipt" | 单实例单公钥（配置事实） | 公钥来源可信装载（`TODO`） |
| "当前进程有权恢复" | 单 OS 身份缩小范围 | 恢复写入前的身份比较，含路径 A 短路点（`TODO`） |

**部署隔离降低风险，但不构成代码保证；M1/M2 下四项代码缺口仍然存在，只是被边界掩盖（`AUDIT`+`ARCH`）。**

---

## 9. 尚未解决的问题

| # | 问题 | 归类 | 阻塞 D2？ |
| --- | --- | --- | --- |
| U1 | 目标部署模型（M1/M2/M3/M4）最终选择——本报告推荐 M2，待用户审查冻结 | 设计决策 | 是 |
| U2 | OS 身份 → executor_id 生产单值还是白名单多值（D-2） | `DEPLOY-UNKNOWN` | 是 |
| U3 | R-A2 的"当前调用者"锚点类型：OS 身份 vs 客户端 claim vs 会话票据（`AUDIT` §9-1） | 设计决策 | 是 |
| U4 | Store 归属模型：持久化列 vs 部署绑定；历史行回填策略（R-B） | 设计决策 | 是 |
| U5 | 客户端公钥来源与轮换/历史密钥（R-C；C2-D key-id 只覆盖 Allocation，`SRC`） | 设计决策 | 是 |
| U6 | 三路径统一身份检查点位置；路径 A `:979` 短路是否强制复验 | 设计决策 | 是 |
| U7 | `JournalBackedExecutor` 生产装配入口（executor_id claim、公钥注册表、store/state 注入）——src 零构造点（`SRC` A9） | `TODO` | 是 |
| U8 | ACL 是否实际执行、`journal_service_sid` 是否必填 fail-closed、跨账户拒绝实测（D-4） | `DEPLOY-UNKNOWN` | 条件性 |
| U9 | M3 共享 Journal 的 per-executor 逻辑游标/子链协议（F2/F4） | `TODO`，独立阶段 | 否（推荐 M2 则不需） |
| U10 | Store/Journal 备份恢复责任方、`e1c_meta` 游标与 Store 一致性备份（D-5/D-8） | `DEPLOY-UNKNOWN` | 条件性 |
| U11 | operation_id 全局唯一性（仅 M4 需要） | `TODO` | 否（推荐 M2 则不需） |

---

## 10. 下一阶段 D2 的设计输入

> 若用户审查后冻结 M2，D2 应以以下为输入；若改选其他模型，U9/U11 需提前独立设计。

1. **目标模型**：M2——多 Executor、各自独立 Journal Service + 独立 Store + 独立 OS 身份。
2. **R-A2 输入**：每实例单值 OS 身份 → executor_id；恢复写入前比较"当前进程身份"与目标 INTENT executor_id，覆盖 A/B/C 三路径，含路径 A `:979` 短路点；锚点类型须先冻结（U3）。
3. **R-B 输入**：每实例 Store 独占 + executor_id 归属列（推荐作为代码保证）；`e1c_meta` 游标同库；历史行回填/不可回填 fail-closed 策略（U4）。
4. **R-C 输入**：客户端按 executor_id 选公钥——可复用服务端注册表但须明确是否进入客户端信任域；证明单一 `_pubkey` 来源可信（U5）。
5. **生产装配**：定义 `JournalBackedExecutor` 的生产配置入口（executor_id claim、公钥、store/state 注入），替代当前仅测试夹具构造（U7）。
6. **ACL 策略**：`journal_service_sid` 未配置时 fail-closed 还是明确接受风险；跨账户拒绝实测计划（U8）。
7. **边界声明**：不声称跨存储原子性/exactly-once；H1′ 解除前提明确为"R-A2+R-B（+按需 R-C）到位"；Journal 与 Store Saga 窗口保留。
8. **测试设计**：多 Executor 独立实例的身份拒绝测试（T16-A/B/C/D）；路径 A 短路点身份检查测试；跨实例 RESULT 隔离测试。

---

## 11. 边界声明

- 本阶段为**只读设计**：未修改任何生产代码、测试、Schema、配置或脚本；未运行任何测试；未实现 R-A2/R-B/R-C。
- 所有结论标注证据来源（`SRC`/`AUDIT`/`ARCH`/`TODO`/`DEPLOY-UNKNOWN`）；**架构推导未动态复现**，不声称任何身份攻击或恢复路径行为已在真实部署中实测。
- 不声称推荐模型已获冻结批准；不声称 R-A2/R-B/R-C 已实现、H1′ 已解除、ACL 隔离已生效、跨账户拒绝已实测。
- 不把测试通过描述为形式化安全证明；不声称跨存储原子性、exactly-once、匿名性或 ZK 性质。
- C2-D 的历史 Snapshot 内容完整性与本报告的身份/归属/拓扑问题是**不同维度**，互不替代。
- 真实部署形态（六个 UNKNOWN + D-1..D-8）仍由部署方书面确认；本报告不为其填补假设。
- 本阶段到此停止，等待用户独立审查报告，再决定是否冻结目标模型并进入 D2。

---

**本阶段停止声明：B1-4.6-C2-C3-D1 — Deployment Model Design 设计报告完成，等待独立审查；未冻结部署模型，未进入 D2。**
