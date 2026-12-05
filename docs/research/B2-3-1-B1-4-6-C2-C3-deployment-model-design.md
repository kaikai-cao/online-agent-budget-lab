# B1-4.6-C2-C3-D1 — Deployment Model Design（C2 部署模型设计）

**阶段类型**：设计阶段（只做架构研究、方案比较与安全边界分析，**不进入代码实现**）
**原始基线 commit**：`37057e66c8ed9bc5c8a97c0196b6053b44ed487d`
**D1-R1 基线 commit**：`59ce2ef440dcb840f432bb82c74803ae4ea39cbd`
**原始分支**：`p2-5-1-c-2-c3-d1-deployment-model-design`
**D1-R1 分支**：`p2-5-1-c-2-c3-d1-r1-m3-replay-design`
**唯一修改文件**：`docs/research/B2-3-1-B1-4-6-C2-C3-deployment-model-design.md`
**前置资料**：`B2-3-1-B1-4-6-C2-C3-design-audit.md`（R-A2/R-B/R-C 与三路径身份校验）、`B2-3-1-B1-4-6-C2-C3-deployment-facts.md`（部署拓扑与信任边界，含 R1 修订）

**D1-R1 修订说明**：本轮依据 D1 独立审查意见，新增 M3 Replay 替代方案（M3-A/B/C）、跨 Executor 身份/密钥/隐私分析与混合模型 M5，重新评价 M1–M5 与 D2 输入。**不推翻原报告、保留已核实的源码事实、不修改生产代码、不提前冻结 M2 或 R-A2/R-B/R-C**。核心区分：**全局 Journal 完整性验证**与**Executor 本地业务状态恢复**不一定采用相同记录范围（详见 §11）。

> 本阶段**不修改**生产代码、测试、Schema、配置或脚本；**不实现** R-A2/R-B/R-C 或任何候选模型；**不运行**任何测试；**不声称**真实部署环境已验证；**不把**候选架构写成已完成功能；**不把**测试通过描述为形式化安全证明。
> 本阶段提交的设计建议**不代表**部署模型已获最终冻结批准。需由用户独立审查，再决定是否冻结并进入 D2。

## 证据来源标记（每项结论均标注）

| 标记 | 含义 |
| --- | --- |
| `SRC` | 基线源码直接确认（文件+函数+行号） |
| `AUDIT` | 前置审计已确认（C2-C3 Design Audit / Deployment Facts） |
| `ARCH` | 架构推导（基于源码/审计的结构性推论，未动态复现） |
| `DESIGN-OPTION` | 待选择设计方案（候选，未选定、未实现） |
| `TODO` | 尚待实现（当前代码与配置均不具备） |
| `DEPLOY-UNKNOWN` | 尚待真实部署验证（仓库无法确定，需部署方书面确认） |

---

## 0. 执行摘要（先看这里）

**推荐结论（建议，非冻结；D1-R1 更新）**：

1. **当前代码最容易支持 / 研究原型先实现：M2（多 Executor、独立 Journal、独立 Store），并在代码层补齐 R-A2/R-B/R-C**。每个 Journal Service 配置本就是"一配置 / 一 pipe / 一 DB / 一幂等库 / 一密钥"（`SRC`，journal_service_config.py:49-56），天然可按 Executor 实例化，无需重构 Journal 链/游标（`ARCH`）。

2. **当前实现下 M3（多 Executor、共享 Journal、独立 Store）确有 Replay 活性故障**——但这是**当前实现的设计选择**（把 Replay 设计成"全链逐条应用 + 单一全局游标 + 单一 `_pubkey`"），**不是架构必然限制**（`SRC`+`ARCH`）。D1 原报告 §7 的结论仅对"当前代码"成立；D1-R1 新增 §11 证明：只要把**全局 Journal 完整性验证**与**Executor 本地业务状态恢复**分离为两种不同记录范围，M3 在协议改造后**可能成立**（`DESIGN-OPTION`，非可行性断言）。

3. **不推荐 M4（共享 Journal + 共享 Store）**：归属、游标、并发、operation_id 全局唯一性四重风险叠加，当前事务模型不足以支撑（`ARCH`）。

4. **M1（单 Executor）仅作单实例降级基线，不作为目标**：按用户明确原则，不为简化实现而牺牲多 Agent 场景（`ARCH`）。

5. **长期完整 IAM 目标架构倾向 M5（私有恢复域 + 全局协调与审计层）**：每个 Executor 保留私有恢复 Journal 与游标（继承 M2 的独立可信边界），全局层只做多 Agent 预算协调、委托授权、跨 Executor 证据引用与审计——用摘要绑定两层，而不是把业务状态恢复放到共享链上（`DESIGN-OPTION`，见 §11.4）。**M2 是当前优先选择，不等于放弃 M3/M5 的研究价值。**

6. **无论选择哪个模型，部署隔离都不能替代代码保证**：`authorize_read` 不绑定 executor_id、Store/State 无归属列、客户端单一 `_pubkey`——这三项在 M1/M2 的独立部署下仍然存在，只是被部署边界掩盖（`SRC`+`ARCH`）。

**三个不同尺度的答案（D1-R1 新增，详见 §12.2）**：
- 当前代码最容易支持：**M1 / M2**（`SRC`+`ARCH`）。
- 研究原型最适合先实现：**M2**（先解决恢复域身份/归属/验签可信边界，`ARCH`）。
- 长期完整 IAM 最值得保留：**M5**（私有恢复域 + 全局协调审计层，`DESIGN-OPTION`）。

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

6. **D1-R1 新增确认——executor_id 被签名覆盖**：Entry 的 `executor_id` 属于 `_UNSIGNED_ENTRY_FIELDS`（journal.py:112-119），即进入 `entry_digest` 并由服务端 `entry_signature` 覆盖；RESULT 的 executor_id 由 signed INTENT 继承（`_executor_id_from_signed_intent`，journal.py:401-436），SQLite helper 列仅作索引、篡改即 fail closed。`verify_integrity()` 对**整个前缀**逐条校验 seq 连续（:612-614）、prev_digest 链（:615-616）、每 entry 的字段集/payload_digest/entry_digest/签名（:617 + `_verify_entry`:537-570）、INTENT-before-RESULT（:618-621）、每 seq 一个 checkpoint 且绑定该 entry_digest（:624-640），helper 列与 signed entry 一致性（:598-603）。**结论**：全局链完整性验证依赖"完整的、按序的条目集合"，与"是否把某条业务状态应用到本地 Store"是两个可分离的动作（`SRC`+`ARCH`，这是 §11.1 M3-A 的源码基础）。

7. **D1-R1 新增确认——四类行为可区分**：① 全局 Journal 链验证（`verify_integrity`/`entries_from` 逐条验签，全链）；② 当前 Executor 业务状态应用（`put_status`，按 op 写本地）；③ 本地 Store 一致性核对（`_reconcile_recovered_with_store`，按 op 取 Store 行）；④ 全局扫描进度持久化（`e1c_meta.last_applied_seq`）。当前代码把②③④绑定在同一 `operation_id` 处理流里并以单一游标表达，但①在源码层面本就是全链动作（`SRC`）。**不得把这四类行为混为一谈**（任务包 §三）。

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

> 这是任务包特别要求正面回答的问题。结论先行（D1-R1 限定语）：**M3 在当前代码的 Journal/游标/验签设计下存在 Replay 活性故障**；**直接给 `entries_from()` 加 `executor_id` 过滤条件**不是有效解法，因为它破坏的是链语义与游标语义，而非只是一个查询条件（`SRC`+`ARCH`）。
> **但"当前实现故障"≠"架构必然不可行"**：D1-R1 新增 §11，分析在不改动全局链验证的前提下通过"全局扫描 + 局部应用"等协议改造使 M3 成立的候选方案。本节只描述**当前实现**的故障与浅层过滤为何无效，最终可行性判断见 §11 与 §12。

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

### 7.3 可能的解决方向（摘要表；完整设计见 §11）

| 方向 | 思路 | 代价 | 与本报告推荐的关系 |
| --- | --- | --- | --- |
| F1 每 Executor 独立 Journal（退化为 M2） | 让每个 Executor 只看含自己 entry 的链 | 放弃共享账本 | **当前阶段优先模型**（§12.3） |
| F2 per-executor 逻辑游标 + 全局物理游标双层（§11.1 M3-A） | 全局扫描校验全链、仅对属于本 Executor 的 entry 应用业务状态，双游标 | 协议级变更：区分 global_scan_cursor / local_apply_cursor，改 checkpoint 语义与 Replay | `DESIGN-OPTION`，需独立设计阶段，非 D2 可直接落地 |
| F3 共享 Journal 但共享完整状态（M4） | 所有 Executor 应用全链到同一状态 | 归属/并发/唯一性风险（§4.3/§4.6） | 不推荐 |
| F4 服务端按 executor_id 提供"可验证专属视图"（§11.2 M3-B） | 服务端内部验全链，向客户端返回带完整性证明的专属记录视图 | 新协议字段、签名/Merkle 承诺、服务端成为额外信任根 | `DESIGN-OPTION`，需独立设计 |
| F5 全局审计 Journal + 私有恢复 Journal（§11.3 M3-C / §11.4 M5） | 双层 Journal，用密码学摘要绑定 | 双写一致性、对账、额外存储/通信 | `DESIGN-OPTION`，长期 IAM 候选 |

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

> **D1-R1 限定**：本节为 D1 原报告的推荐，保留作为历史证据。其中"M3 有结构性活性故障"仅指**当前实现**（§7）；D1-R1 新增 §11（协议改造候选）与 §12（M1–M5 重评）后，**最终推荐与三尺度答案以 §12 为准**——即"当前阶段优先 M2、长期 IAM 倾向 M5、不把 M3 判定为架构不可行"。

**推荐（D1 原文）：M2（多 Executor、独立 Journal、独立 Store），代码层同步补齐 R-A2/R-B/R-C。**

- **为什么选它**：
  1. 与当前代码结构兼容——"一配置一 pipe 一 DB 一密钥"（`SRC`）天然按 Executor 实例化，无需重构 Journal 链/游标（`ARCH`）。
  2. Replay 只遍历本 Executor 历史，不触发 §7 的全局游标冲突（`ARCH`）。
  3. 正面支持多 Executor，符合"不牺牲多 Agent 场景"的原则（`ARCH`）。
  4. 故障域按 Executor 隔离，一个 Executor 的损坏不传播（`ARCH`）。
- **放弃其他模型的原因（D1 原文）**：M1 不支持多 Agent；M3 在**当前实现**下有结构性活性故障且不能靠过滤字段解决（§7）；M4 风险叠加且不比 M2 带来明确收益（`ARCH`）。（D1-R1 补充：M3 经协议改造的候选见 §11，非架构必然不可行。）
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
| U1 | 目标部署模型（M1/M2/M3-A/B/C/M4/M5）最终选择——当前阶段优先 M2、长期倾向 M5，待用户审查冻结 | `DESIGN-OPTION`+设计决策 | 是 |
| U2 | OS 身份 → executor_id 生产单值还是白名单多值（D-2） | `DEPLOY-UNKNOWN` | 是 |
| U3 | R-A2 的"当前调用者"锚点类型：OS 身份 vs 客户端 claim vs 会话票据（`AUDIT` §9-1） | 设计决策 | 是 |
| U4 | Store 归属模型：持久化列 vs 部署绑定；历史行回填策略（R-B） | 设计决策 | 是 |
| U5 | 客户端公钥来源与轮换/历史密钥（R-C；C2-D key-id 只覆盖 Allocation，`SRC`） | 设计决策 | 是 |
| U6 | 三路径统一身份检查点位置；路径 A `:979` 短路是否强制复验 | 设计决策 | 是 |
| U7 | `JournalBackedExecutor` 生产装配入口（executor_id claim、公钥注册表、store/state 注入）——src 零构造点（`SRC` A9） | `TODO` | 是 |
| U8 | ACL 是否实际执行、`journal_service_sid` 是否必填 fail-closed、跨账户拒绝实测（D-4） | `DEPLOY-UNKNOWN` | 条件性 |
| U9 | M3-A 双游标（global_scan_cursor/local_apply_cursor）、跨 Executor 错误分类、Receipt 验签范围限定（§11.1） | `DESIGN-OPTION`/`TODO`，独立阶段 | 否（选 M2 则不需） |
| U10 | Store/Journal 备份恢复责任方、`e1c_meta` 游标与 Store 一致性备份（D-5/D-8） | `DEPLOY-UNKNOWN` | 条件性 |
| U11 | operation_id 全局唯一性 / 命名空间（M3 共享 Journal 与 M4 需要） | `TODO` | 条件性 |
| U12 | M3-B 可验证视图的完整性证明机制（signed checkpoint + Merkle/witness）与 Service 信任根接受度（§11.2） | `DESIGN-OPTION` | 否 |
| U13 | M3-C/M5 双层 Journal 摘要绑定、对账与双写一致性策略；委托凭证生命周期（§11.3/§11.4） | `DESIGN-OPTION` | 否（长期 IAM 时是） |
| U14 | 跨 Executor 隐私：Journal payload 是否加密/受控读取；全局审计是否只存摘要（§11.5） | `DESIGN-OPTION` | 条件性 |

---

## 10. 下一阶段 D2 的设计输入

> D1-R1 提供三个尺度的答案（§12.2）：当前代码最易 M1/M2、原型先实现 M2、长期 IAM 目标 M5。以下 D2 输入以"当前阶段优先 M2"为前提；若审查后改选 M3-A 或 M5，需追加对应分支输入。

**通用输入（任何模型都必需）**：
1. **R-A2**：锚点类型冻结（OS 身份 / 客户端 claim / 会话票据，U3）；恢复写入前比较"当前进程身份"与目标 INTENT executor_id，覆盖 A/B/C 三路径，含路径 A `:979` 短路点。
2. **R-B**：Store 归属模型（持久化列 vs 部署绑定）；`e1c_meta` 游标是否纳入归属；历史行回填/不可回填 fail-closed（U4）。
3. **R-C**：客户端公钥来源与轮换；按 executor_id 选公钥（可复用服务端注册表但须明确是否进入客户端信任域）；证明单一 `_pubkey` 来源可信（U5）。
4. **生产装配**：定义 `JournalBackedExecutor` 生产配置入口（executor_id claim、公钥、store/state 注入），替代当前仅测试夹具构造（U7）。
5. **ACL 策略**：`journal_service_sid` 未配置时 fail-closed 还是明确接受风险；跨账户拒绝实测计划（U8）。
6. **边界声明**：不声称跨存储原子性/exactly-once；H1′ 解除前提为"R-A2+R-B（+按需 R-C）到位"；Journal 与 Store Saga 窗口保留。
7. **目标模型**：先冻结 M1/M2/M3-A/M4/M5 取舍（U1）；M2 优先不等于放弃 M3/M5 研究价值。

**若冻结 M2 的追加输入**：每 Executor 独立 Journal Service + 独立 Store + 独立 OS 身份；测试设计含多 Executor 独立实例身份拒绝（T16-A/B/C/D）、路径 A 短路点身份检查、跨实例 RESULT 隔离；预留与未来全局协调层（M5）的摘要接口。

**若改选 M3-A 的追加输入（U9/U11）**：先完成独立协议设计——global_scan_cursor/local_apply_cursor 双游标语义与持久化、① 全链验证与② ③ 局部应用的分离、跨 Executor 错误分类（① 层异常 fail closed / ② ③ 层异常隔离）、Receipt 验签范围限定（仅本 Executor）、按已签名 executor_id 选择子集、operation_id 全局唯一性/命名空间、跨 Executor 组合测试。

**若改选 M5 的追加输入（U13/U14）**：全局协调层职责边界、委托凭证签发/验证/吊销与摘要绑定、双层 Journal 对账与双写一致性策略、全局审计是否只存摘要、全局层信任模型与 Web 平台集成接口。

---

## 11. M3 Replay Alternatives and Hybrid Deployment Model（D1-R1 新增）

> **本章核心命题**：**全局 Journal 完整性验证**与**Executor 本地业务状态恢复**不是同一件事，不必须采用相同的记录范围（`ARCH`，源码支持见 §2.6/§2.7）。当前实现的活性故障源于把二者绑定为"全链逐条应用 + 单一游标"；解除绑定后，M3 存在可研究的协议改造路径。本章全部方案均为 `DESIGN-OPTION`，**未选定、未实现**，不预先认定其可行。

### 11.0 四种行为的严格区分（贯穿本章）

| # | 行为 | 范围 | 当前源码 | 证据 |
| --- | --- | --- | --- | --- |
| ① | 全局 Journal 链验证 | **全链、按序、不可跳过** | `verify_integrity()` 校验 seq 连续/prev_digest/签名/checkpoint/INTENT-before-RESULT；`entries_from()` 逐条验签后按 signed seq 返回 | `SRC` journal.py:497-518/581-641 |
| ② | 当前 Executor 业务状态应用 | **仅属于本 Executor 的 RESULT** | `put_status(con, operation_id, ...)` 按 op 写 `e1c_status`；不按 executor 过滤，靠"遍历到的 RESULT 都视为自己的"假设 | `SRC` journal_backed_executor.py:169-199/891-911 |
| ③ | 本地 Store 一致性核对 | **仅本 Executor 的 op** | `_reconcile_recovered_with_store` 按 operation_id 取 Store 行、四字段 + binding_json 自洽核对 | `SRC` :747-818 |
| ④ | 全局扫描进度持久化 | **全局 seq（单点）** | `e1c_meta.last_applied_seq` / `last_checkpoint_digest`，禁止回退 | `SRC` :103-122/203-266 |

- **当前故障的根因**：② ③ ④ 都绑定在"连续全局前缀逐条应用"上，使 B 的 RESULT 既触发②又触发③，而①要求它必须在场——三者冲突导致 A 卡死（§7.1，`ARCH`）。
- **本章方案的方向**：保留 ① 的**全链、按序、完整前驱关系**；把 ② ③ 限定为"按已签名 executor_id 选择属于本 Executor 的子集"；把 ④ 拆为"全局扫描游标 + 局部应用游标"（`DESIGN-OPTION`）。
- **红线**：任何方案都**不得**通过从 `entries_from()` 查询结果中删除其他 Executor 的记录来伪造局部 Replay——那会让①失效（`ARCH`，对应验收点 1）。

### 11.1 M3-A：全局扫描、仅应用当前 Executor 记录

**设计**（`DESIGN-OPTION`）：A、B 共享 Journal、独立 Store。A 恢复时：

1. 从 `global_scan_cursor` 读取**全局**条目（不删任何记录），逐条执行 ① 全链验证：seq 连续、prev_digest 链、每 entry 签名、checkpoint 绑定、INTENT-before-RESULT（`SRC` 依据见 §2.6；保留完整链顺序与前驱关系，`ARCH`）。
2. 对每条 entry 读取**已签名覆盖**的 `executor_id`（journal.py:112-119，位置在 entry_digest 内；RESULT 的 executor_id 继承 signed INTENT，:401-436），据此判断是否属于 A（`SRC`+`ARCH`）。
3. 属于 A 的 RESULT：执行 ③ 本地 Store 核对（四字段 + binding_json 自洽），通过后执行 ② 写 A 的 `e1c_status`（`ARCH`）。
4. 属于 B 的 entry：**不写 A 的 Store、不作为 A 的操作恢复**；但**仍完成 ① 的全链验证**（`ARCH`，红线见 §11.0）。
5. 满足完整性与一致性后，推进 `global_scan_cursor`；另设 `local_apply_cursor` 记录 A 的业务应用进度（`DESIGN-OPTION`）。

**逐项分析（任务包 §四 必答）**：

| 问题 | 结论 | 证据 |
| --- | --- | --- |
| 与现有全局 seq / hash-chain 语义兼容？ | **兼容，前提是①对全链按序执行、不跳过**。seq/prev_digest/checkpoint 仍是全链的；只是在②阶段按 executor_id 选择子集。当前代码不兼容是因为② ③ ④ 未分离（`SRC`+`ARCH`） | `SRC` journal.py:497-518/581-641 + `ARCH` |
| 是否需区分 global_scan_cursor 与 local_apply_cursor？ | **需要**。单一 `last_applied_seq` 无法同时表达"全链扫到哪"与"A 应用到哪"；建议全局扫描游标绑定全局 checkpoint_digest，局部应用游标按 A 的最后一条已应用 entry（或其逻辑序号）独立持久化（`DESIGN-OPTION`） | `SRC` :203-266 + `ARCH` |
| 跳过他人 RESULT 如何保持链完整性？ | **不跳过验证**：B 的 entry 仍参与 seq 连续、prev_digest、签名、checkpoint 校验；只是跳过② ③。若 B 的 entry 签名/digest/链接异常，A 的恢复**必须 fail closed**——因为①是全链属性，跳过会破坏证明（对应验收点 2） | `SRC` + `ARCH`（红线） |
| 他人 INTENT/RESULT 如何配对？ | 由服务端写入侧与 `verify_integrity` 的 INTENT-before-RESULT 保证（journal.py:618-621）；A 在扫描中用 `seen_intents` 按 operation_id 跟踪即可，仍按全链顺序（`SRC`+`ARCH`） | `SRC` journal.py:618-621 + :883-886 |
| A 是否需要验证 B 的 Receipt？ | **不需要**。B 的 Receipt 由服务端写入侧 `validate_result_receipt` + `public_key_for(B)` 验证（journal_service.py:201-212，`SRC`）；A 只需验证 B 的 **Journal Entry 签名**（服务端 verify_key，与 ① 同一把 key），无需 B 的 Receipt 公钥。这既避免 A 持有 B 公钥的信任问题，也保留链完整性（`ARCH`）。**注意**：当前 `recover_result_from_entry` 固定用单一 `_pubkey` 验所有 RESULT（:891-895），M3-A 必须改造为"只对属于 A 的 RESULT 调用 Receipt 验签"，否则会重现 §7.1 故障（`TODO`） | `SRC` + `ARCH` |
| B 的 Entry 签名如何验证？ | 用服务端 `verify_key`，与 A 自己的 entry 同一把（`_verify_entry`，journal.py:537-570）；A 无需 B 的公钥。`entries_from` 已在服务端返回前逐条验签（journal.py:511 / service:319-321），但 A 端仍应能独立复验以防服务端返回被篡改（`DESIGN-OPTION`） | `SRC` |
| 他人异常记录是否影响 A 恢复？ | **分两类**：① 层异常（签名/digest/seq/checkpoint/INTENT-before-RESULT 破坏）→ 影响全体、A 必须 fail closed；② ③ 层异常（B 的 Receipt 验签失败、B 的 Store 缺失）→ **不影响 A**，因为 A 不应用 B 的业务状态，且 B 的 Receipt 已由服务端在写入时验证。这个区分是验收点 2 的核心——**跳过 B 的业务状态 ≠ 跳过 B 的链验证** | `SRC`+`ARCH` |
| 中途失败是否回滚整个扫描事务？ | **是**。当前 `write_transaction` 包裹整个 replay（:944/961），任一 entry 失败整事务回滚、游标不推进（`SRC`）。M3-A 保留此语义：无论失败来自①还是 A 的②③，整事务回滚；但需明确"①失败"与"A 的② ③失败"是不同错误类型，便于诊断（`DESIGN-OPTION`） | `SRC` :896-921 + `ARCH` |
| 全局 checkpoint 与 A 本地 Store 如何绑定？ | 全局扫描游标绑定全局 checkpoint_digest（证明"A 已验证到该全局点"）；A 的本地 Store 行仍由其四字段内容约束。二者**不要求逐 op 一一对应**（A 的 Store 只含 A 的 op），但需能证明"A 的已应用集合是该全局前缀中属于 A 的子集"——可通过局部应用游标 + 每条已应用 entry 的 entry_digest 序列实现（`DESIGN-OPTION`） | `ARCH` |
| A 本地缺失与 B 本地缺失是否不同处理？ | **是**。A 的 Store 行缺失（A 的 RESULT 已上链但本地 Store 无行）→ 按 H1' fail closed（:769-775，`SRC`）。B 的 Store 行缺失 → 与 A 无关，A 不核对 B 的 Store、不 fail closed（`ARCH`）。当前代码不区分，导致 B 的缺失也阻断 A（§7.1 步骤 4），这是 M3-A 必须修复的点（`TODO`） | `SRC` :769-775 + `ARCH` |

**M3-A 结论**（`DESIGN-OPTION`）：在保留 ① 全链验证的前提下，M3-A 在协议层**可能成立**；它不满足"只加一个过滤条件"的最小改动，需要① ② ③ ④ 分离、双游标、Receipt 验签范围限定、跨 Executor 错误分类五类改造（`TODO`）。**这不是已验证可行，只是不存在已识别的架构必然矛盾**；实现前须以独立阶段设计并通过多 Executor 组合测试（`ARCH`）。

### 11.2 M3-B：全局扫描 + Executor 专属可验证视图

**设计**（`DESIGN-OPTION`）：Journal Service 内部保留并验证完整全局链，向每个 Executor 返回**可验证的专属记录视图**（不是简单按 executor_id 过滤）。

| 分析点 | 结论 | 证据 |
| --- | --- | --- |
| Service 能否内部完成全局链验证？ | **能**。当前 `verify_integrity`（启动，journal_service_main.py:106-117）与 `entries_from`（返回前逐条验签，journal.py:511）已在服务端执行；M3-B 复用并扩展为"按请求视图的完整性证明"（`SRC`+`DESIGN-OPTION`） | `SRC` |
| 如何证明返回给 A 的记录确实属于 A？ | 每条 entry 的 executor_id 已被服务端签名覆盖（journal.py:112-119）；Service 返回的视图须附带这些 signed entry 原对象，A 用服务端 verify_key 验签后读取 executor_id，而非信任 Service 的过滤声明（`SRC`+`ARCH`） | `SRC` |
| 需 signed checkpoint / Merkle proof？ | **需要某种可验证摘要**。单纯返回 signed entry 只能证明"返回的 entry 真实"，不能证明"没有隐藏属于 A 的 entry"。建议：Service 对"该视图对应的全局 checkpoint（含 seq 与 journal_head_digest）"签发 checkpoint 签名（当前已有 `checkpoint_signature`，journal.py:121-123/438-445），并附 Merkle 承诺覆盖视图内全部 entry_digest + 全局 head；A 验证 checkpoint 签名与 Merkle 路径（`DESIGN-OPTION`） | `SRC` + `DESIGN-OPTION` |
| A 如何检测 Service 隐藏/删除属于 A 的记录？ | **这是 M3-B 的硬问题**：若 Service 是唯一账本持有者，A 无法仅凭视图证明"未收到属于我的记录"（缺少独立副本）。可缓减但不可根除：① 视图附带单调递增全局 seq 区间 + checkpoint 签名，A 检测到 seq 跳跃/区间缺口；② A 保存上次已见 A-entry 的 entry_digest 与 seq，要求本次视图的 A 子集连续衔接；③ 引入外部 witness/gossip 对 checkpoint 签名做一致性观察。无任何机制时，Service 可作恶隐藏——必须显式承认（`ARCH`+`DESIGN-OPTION`） | `ARCH` |
| 全局 seq 与局部视图游标如何对应？ | 视图游标 = 处理到的全局 seq（可能跳过 B 的 seq，但 seq 区间须连续可验证）；局部应用游标记录 A 最后应用的 A-entry。二者分离，同 M3-A（`DESIGN-OPTION`） | `ARCH` |
| Service 是否成为额外信任根？ | **是**。即使有 signed checkpoint + Merkle proof，A 对"视图完整性（无遗漏）"的信任仍依赖 Service 的签名与 witness；M3-B 把信任从"共享账本内容"转移到"Service + 摘要机制"，并未消除信任根，只是使其可审计/可检测（`ARCH`）。这与 M2 的"物理独立账本"是不同信任模型 | `ARCH` |

**M3-B 结论**（`DESIGN-OPTION`）：M3-B 能降低 A 的读取面与验签负担，但**不能仅靠"按 executor_id 过滤"实现**；必须以 signed checkpoint + 可验证摘要（Merkle 或等价）支撑，且**Service 仍是视图完整性的信任根**。遗漏检测在没有外部 witness 时不可完全解决（`ARCH`）。

### 11.3 M3-C：全局审计 Journal + 私有恢复 Journal（双层）

**设计**（`DESIGN-OPTION`）：全局 Journal 负责跨 Executor 审计与协调，私有 Journal 负责本 Executor 恢复，两层用密码学摘要绑定。

| 分析点 | 结论 | 证据 |
| --- | --- | --- |
| 两层绑定关系 | 私有 Journal 的每条 INTENT/RESULT（或其 entry_digest / checkpoint_digest）以摘要形式写入全局 Journal 作为证据引用；全局层不重复承载业务 payload。绑定须双向可验证：私有 entry_digest → 全局引用摘要；全局 checkpoint → 私有恢复锚点（`DESIGN-OPTION`） | `ARCH` |
| INTENT/RESULT 记录顺序 | 私有层保留完整 INTENT-before-RESULT 与链语义（journal.py:618-621，`SRC`）；全局层记录私有层摘要的到达顺序，二者顺序不必相同，但摘要须可追溯到私有层的 signed entry（`DESIGN-OPTION`） | `SRC`+`DESIGN-OPTION` |
| 两层写入不一致如何恢复 | **关键难点，不得声称天然解决**。需定义 authority 与对账：① 私有层为恢复 authority、全局层为审计 authority；② 不一致时以 signed 摘要为准做补偿写入或对账标记，禁止静默补齐（`DESIGN-OPTION`） | `ARCH` |
| 是否引入双写一致性问题 | **是，必然引入**。私有写入与全局摘要写入无原子性（当前 Journal 与 Store 已是 Saga 窗口，execution_store.py:54-76，`SRC`；两层 Journal 同理）。崩溃窗口可导致"私有有、全局无"或反之，须显式定义幂等和对账，不声称原子性或 exactly-once（`ARCH`） | `SRC`+`ARCH` |
| 如何防止一层有另一层无 | 周期性对账扫描 + 摘要比对；发现单边记录时 fail-closed 告警或补偿，不容忍静默丢失。若要求强一致则需把两层放同一事务——那会退化为共享存储，失去分层意义（`DESIGN-OPTION`+`ARCH`） | `ARCH` |
| 全局审计证据如何验证 | 全局层只存摘要，验证需配合私有层原 entry（提供 entry_digest 与签名）；或全局层存可独立验证的 signed statement。审计方若只有全局层，须能凭摘要向私有层发起可验证查询（`DESIGN-OPTION`） | `ARCH` |
| 额外成本 | 双份存储、双份写入与通信、对账逻辑、跨层摘要一致性测试；故障面扩大到两层（`ARCH`） | `ARCH` |

**M3-C 结论**（`DESIGN-OPTION`）：双层架构可解耦"恢复活性"与"全局审计"，但**引入双写一致性与对账负担，不能只画两层图就算解决**（对应验收点 3 的同源问题）。是否值得取决于"全局审计"是否确为硬需求（`ARCH`）。

### 11.4 M5：私有恢复域 + 全局协调与审计层（新增混合模型）

**架构**（`DESIGN-OPTION`）：每个 Executor 拥有独立的 ① Executor 身份、② ExecutionStore、③ 私有恢复 Journal、④ 恢复游标；全局层负责多 Agent 预算协调、委托授权关系、跨 Executor 证据引用、全局审计、必要的跨 Agent 状态验证。

```mermaid
flowchart TB
    subgraph P1["私有恢复域 A（独立可信边界）"]
        EA["Executor A + 身份"] --> JA["私有恢复 Journal A<br/>全链完整 + 本 Executor 恢复"]
        JA --> SA["ExecutionStore A + 游标 A"]
    end
    subgraph P2["私有恢复域 B"]
        EB["Executor B + 身份"] --> JB["私有恢复 Journal B"]
        JB --> SB["ExecutionStore B + 游标 B"]
    end
    G["全局协调与审计层<br/>预算协调 / 委托授权 / 证据引用 / 全局审计"]
    JA -.->|摘要绑定: entry_digest/checkpoint_digest| G
    JB -.->|摘要绑定| G
    G -.->|委托授权关系| EA
    G -.->|委托授权关系| EB
```

**分析（任务包 §六 必答）**：

| 分析点 | 结论 | 证据 |
| --- | --- | --- |
| 私有恢复域如何保持独立 | 每 Executor 的恢复链、Store、游标物理独立，等价于 M2 的可信边界；全局层不参与逐条业务恢复，因此不引入 M3 的全局游标活性冲突（`ARCH`） | `ARCH` |
| 全局预算与私有 Journal 如何关联 | 全局预算/委托关系以签名凭证存在全局层；私有 Journal 的 Allocation Receipt 引用全局凭证摘要或 coordinator_id/snapshot（C2-D 已有 `config_snapshot_id`/`budget_receipt_digest`/`cross_layer_digest` 字段可作绑定基础，`SRC` allocation_snapshot.py:5/127-166）。关联是摘要级，不复制业务 payload（`DESIGN-OPTION`） | `SRC`+`DESIGN-OPTION` |
| 跨 Executor 委托操作如何形成可验证证据 | 委托方在全局层签发委托授权（含预算、范围、被委托 executor_id、有效期），被委托方私有 Journal 的 Receipt 引用该委托凭证摘要；验证时凭摘要向全局层取签名凭证核验。形成"委托可追溯、执行在私有域"的证据链（`DESIGN-OPTION`） | `ARCH` |
| 全局审计是否需要完整业务 payload | **不必**。全局层只需摘要（operation_id、executor_id、结果/Receipt digest、预算凭证 digest）即可审计"谁在何时据何委托做了何操作的证据"；完整 payload 留在私有域，**降低跨 Executor 隐私泄露**（`ARCH`+`DESIGN-OPTION`） | `ARCH` |
| 两层数据如何摘要绑定 | 私有层每条关键 entry 的 entry_digest / checkpoint_digest → 全局层证据引用摘要；全局层委托凭证摘要 → 私有层 Receipt 引用。双向摘要绑定使任一层可验证另一层的存在性（`DESIGN-OPTION`） | `ARCH` |
| 是否降低 M3 全局 Replay 复杂度 | **是**。私有 Journal 只含本 Executor 记录，Replay 回到 M2 的简单语义（无需 M3-A 的双游标与跨 Executor 错误分类）；全局层不参与逐条业务恢复（`ARCH`+`DESIGN-OPTION`） | `ARCH` |
| 是否引入额外同步/双写/恢复成本 | **是**。全局协调层与私有恢复层之间仍存在摘要绑定的一致性与对账问题（与 M3-C 同源），以及委托凭证的签发/验证/吊销生命周期、跨层可用性依赖。M5 把"全局 Replay 活性"问题换成"跨层摘要一致性 + 委托生命周期"问题，**不是消除复杂度，而是转移复杂度**（对应验收点 3：`ARCH`） | `ARCH` |

**M5 结论**（`DESIGN-OPTION`）：M5 是一个**架构候选而非已定方案**。它把多 Agent 协调/审计与单 Executor 恢复职责分离，理论上兼顾"全局可协调"与"局部独立可信"；但它**未解决双写/对账与委托生命周期问题**，且全局层成为新的协调信任点。是否采用取决于全局审计与跨 Agent 委托是否为硬需求（`ARCH`）。

### 11.5 跨 Executor 身份、密钥与隐私（任务包 §五 必答）

| # | 问题 | 结论（M3/M5 语境） | 证据 |
| --- | --- | --- | --- |
| 1 | A 能否读取 B 的 INTENT/RESULT？ | 当前 M3 实现下**能**：`authorize_read` 只查 OS 身份有键，无 operation/executor 过滤（`SRC`）。M3-A/B 需新增读取授权或视图隔离（`TODO`） | `SRC` journal_identity.py:325-333 |
| 2 | A 是否需验证 B 的 Journal Entry 签名？ | **是**（① 全链验证的一部分），用服务端 verify_key，无需 B 的公钥（`SRC`+`ARCH`） | `SRC` journal.py:537-570 |
| 3 | A 是否需验证 B 的 Receipt？ | **不需要**（M3-A 结论）：B 的 Receipt 由服务端写入侧验证；A 验 B 的 Receipt 既无信任来源也无必要（`ARCH`） | `ARCH` |
| 4 | B 的公钥从哪可信获取？ | 服务端 `executor_public_keys` 注册表（写入侧，`SRC`）；客户端缺注册表（R-C `DESIGN_REQUIRED`，`AUDIT`）。若 A 需验 B Receipt，须先解决 R-C 客户端注册表（`TODO`） | `SRC`+`AUDIT` |
| 5 | 密钥轮换后如何验证历史 Entry/Receipt？ | Entry 签名用服务端 key（可轮换但需历史 key 可用）；Receipt 用 executor key，当前**无轮换机制**（`SRC`）。历史 Receipt 验证需按 key-id 选历史公钥（C2-D key-id 只覆盖 Allocation，不覆盖 Execution Receipt，`SRC`+`AUDIT`）→ `TODO` | `SRC`+`AUDIT` |
| 6 | 是否存在跨 Executor operation_id 冲突？ | 幂等键 `(operation_id, phase)` 无 executor 维度（`SRC`，journal_idempotency.py:68-72）；M3 共享 Journal 时须定义 operation_id 全局唯一或命名空间，否则 A/B 同 op 冲突（`ARCH`+`DESIGN-OPTION`） | `SRC`+`ARCH` |
| 7 | 如何避免 A 将 B 的 RESULT 应用到自己 Store？ | 按已签名 `entry.executor_id` 选择子集（M3-A 步骤 2-4）；禁止用单一 `_pubkey` 无条件验所有 RESULT（`TODO`） | `SRC`+`ARCH` |
| 8 | Journal payload 是否暴露敏感参数/结果/轨迹？ | 当前 envelope 含 result、binding_digest、execution_receipt（`SRC`，journal_client.py:120-136），`authorize_read` 无隔离 → 共享 Journal 下 A 可读 B 的 result 与活动轨迹（`ARCH`） | `SRC`+`ARCH` |
| 9 | 如何减少信息泄露？ | 加密 payload / 受控读取授权 / M3-B 可验证视图 / M5 全局层只存摘要（`DESIGN-OPTION`）。均需新增协议，当前无（`TODO`） | `DESIGN-OPTION` |
| 10 | 恶意/故障 Executor 异常 Entry 能否阻断他人恢复？ | **① 层异常（链破坏）会阻断全体**——这是全局链的固有属性，M3-A 下 A 必须 fail closed；② ③ 层异常（B 的 Receipt/Store 问题）不应阻断 A（M3-A 错误分类，`ARCH`）。当前实现不分类，导致 B 的② ③异常也卡住 A（§7.1，`SRC`） | `SRC`+`ARCH` |

**五类机制必须区分，不能互相替代**（`AUDIT`+`ARCH`）：① Entry 签名验证（服务端 key，全链）；② Receipt 签名验证（executor key，按 op）；③ Executor 身份归属验证（当前恢复者 vs entry.executor_id，缺）；④ Journal 读取授权（`authorize_read` 无 executor 语义）；⑤ 业务状态应用权限（按 executor_id 选择子集）。

---

## 12. 重评 M1–M5 与最终推荐（D1-R1 更新）

### 12.1 扩展方案比较表（M1–M5）

| 维度 | M1 | M2 | M3（当前实现） | M3-A/B/C（改造后） | M4 | M5 |
| --- | --- | --- | --- | --- | --- | --- |
| 身份隔离 | 强 | 强 | 弱 | 中（需 R-A2/R-C） | 弱 | 强（私有域独立） |
| Journal 读取隔离 | 强 | 强 | 无（`SRC`） | 中（M3-B 视图） | 无 | 强（私有 Journal） |
| Store 归属 | 中（部署绑定） | 中 | 低 | 中（需归属列） | 低 | 中（私有域独占） |
| 全局链完整性 | 单实例 | 单实例 | 全链（`SRC`） | 全链（M3-A 保留） | 全链 | 分层（私有全链+全局摘要） |
| 局部恢复活性 | 可 | 可 | **卡死**（§7.1） | 可（双游标，`DESIGN-OPTION`） | 卡死 | 可（私有域简单） |
| 跨 Executor 审计 | 无 | 需额外层 | 天然有（共享链） | 天然有 | 天然有 | 有（全局层，`DESIGN-OPTION`） |
| 隐私保护 | 强 | 强 | 弱（可读他人） | 中（视图/加密） | 弱 | 强（全局只存摘要） |
| 密钥管理 | 低 | 中 | 高 | 高（注册表+轮换） | 高 | 高 |
| 并发扩展 | 无 | N 实例 | 共享但卡死 | 共享可扩（`DESIGN-OPTION`） | 高风险 | 私有并行+全局协调 |
| 故障隔离 | 强 | 强 | 弱（回滚耦合） | 中（① 层仍耦合） | 弱 | 强（私有域隔离） |
| 实现/测试/运维成本 | 低 | 中 | — | 高（协议级） | 最高 | 高（跨层+委托） |
| 与 IAM 预算/委托兼容 | 弱 | 需全局层 | 中 | 中 | 中 | **强**（全局协调层） |
| Web 平台集成复杂度 | 低 | 中 | 高 | 高 | 高 | 中高（全局层接口） |

### 12.2 三个尺度的答案（可不同）

1. **当前代码最容易支持**：**M1 / M2**（`SRC`+`ARCH`）——"一配置一 pipe 一 DB 一密钥"可实例化；无需改链/游标模型。
2. **研究原型最适合先实现**：**M2**（`ARCH`）——先把恢复域的身份锚点（R-A2）、Store 归属（R-B）、客户端公钥可信（R-C）做对；这是所有模型的前提，M3/M5 都依赖它。
3. **长期完整 IAM 最值得保留**：**M5**（`DESIGN-OPTION`）——兼顾多 Agent 预算/委托协调与单 Executor 独立可信恢复；全局层只存摘要，隐私友好。

### 12.3 当前推荐及其适用边界

**仍推荐 M2 作为当前阶段优先选择**（`ARCH`，非冻结），但基于完整比较而非"当前代码限制"：

- **为什么 M2 优先**：① 它先解决所有模型共同的前提——恢复域可信边界（R-A2/R-B/R-C）；② 当前代码最容易支持，风险最低；③ 故障域隔离，避免 M3 的① 层耦合与 M4 的并发风险；④ 不牺牲多 Executor 场景（`ARCH`）。
- **M2 如何支持多 Agent 全局预算协调**：M2 本身只给独立恢复域；全局预算/委托协调需要**独立全局协调与审计层**——即 M5 的全局层。因此更准确的表述是：**当前实现 M2 的恢复域 + 预留 M5 全局层接口**，而非永远停留在纯 M2（`DESIGN-OPTION`）。
- **是否需要独立全局协调层**：若存在跨 Executor 委托与统一预算，则需要；若各 Executor 预算独立，则可省略（`ARCH`+`DEPLOY-UNKNOWN`）。
- **M2 不意味着放弃 M3/M5**：M3-A 证明共享 Journal 在协议改造后可能存在；M5 是长期 IAM 候选。二者应作为独立研究阶段，而非被"当前选 M2"否定（`ARCH`）。
- **适用边界**：M2 适合"每 Executor 独占 Journal/Store、全局协调需求有限或可独立层满足"的部署；若部署方要求单一共享账本且跨 Agent 审计为硬需求，则需重新评估 M3-A/M5（`DESIGN-OPTION`+`DEPLOY-UNKNOWN`）。

### 12.4 当前实现与目标架构的主要差距（`TODO`/`AUDIT`）

1. 三路径身份比较缺失、路径 A 幂等短路跳过本次验签（R-A2，`AUDIT`）。
2. Store/State 无归属列、`e1c_meta` 单一游标（R-B，`SRC`）。
3. 客户端单一 `_pubkey`、无注册表与轮换（R-C，`SRC`+`AUDIT`）。
4. `JournalBackedExecutor` 无生产装配入口（`SRC` A9）。
5. M3-A/B/C 与 M5 所需的双游标、可验证视图、双层摘要绑定、对账、委托生命周期——**全部未实现**（`TODO`）。
6. 跨存储原子性、exactly-once 不在当前架构能力内（`SRC`+`AUDIT`）。

---

## 13. 边界声明

- 本阶段为**只读设计修订**：未修改任何生产代码、测试、Schema、配置或脚本；未运行任何测试；未实现 R-A2/R-B/R-C、M3-A/B/C 或 M5。
- 所有结论标注证据来源（`SRC`/`AUDIT`/`ARCH`/`DESIGN-OPTION`/`TODO`/`DEPLOY-UNKNOWN`）；**架构推导与设计方案均未动态复现**，不声称任何身份攻击、恢复路径或候选模型行为已在真实部署中实测。
- 不声称推荐模型已获冻结批准；不声称 R-A2/R-B/R-C 已实现、H1′ 已解除、ACL 隔离已生效、跨账户拒绝已实测；**不提前冻结 M2，也不把 M3/M5 判定为架构不可行或已可行**。
- 候选方案（M3-A/B/C、M5）均为 `DESIGN-OPTION`：不声称其满足形式化安全、原子性、exactly-once、匿名性或 ZK 性质；M3-C/M5 的双写一致性与对账问题明确未解决。
- 不把测试通过描述为形式化安全证明；不声称跨存储原子性或 exactly-once。
- C2-D 的历史 Snapshot 内容完整性与本报告的身份/归属/拓扑问题是**不同维度**，互不替代。
- 真实部署形态（六个 UNKNOWN + D-1..D-8）仍由部署方书面确认；本报告不为其填补假设。
- 本阶段到此停止，等待用户独立审查报告，再决定是否冻结目标模型并进入 D2。

---

**本阶段停止声明：B1-4.6-C2-C3-D1 / D1-R1 — Deployment Model Design 设计报告（含 M3 Replay 替代方案与混合模型）已完成，等待独立审查；未冻结部署模型，未进入 D2。**
