# B1-4.6-C2-C3-DEPLOYMENT-FACTS — C2 部署拓扑与信任边界只读审计

**阶段类型**：只读审计（不重复身份代码审计，不修改代码/测试/Schema/配置，不创建分支/提交，不运行测试）
**审计基线**：`10529dc0d8ad0fd59bafb76049c663b44a077375`
**实际核对源码状态**：HEAD `83fea3f47faec277f37fcf41581abdfd0fa16106`（上一阶段 C2-C3-DESIGN-AUDIT 报告提交）。已用 `git diff --stat 10529dc HEAD -- src tests` 确认源码与测试**零差异**，因此本报告的源码结论等价于基线 `10529dc`。
**承接**：`B2-3-1-B1-4-6-C2-C3-design-audit.md`（R-A2/R-B/R-C 均为 DESIGN_REQUIRED，三路径身份校验 DESIGN_HOLD）。

**R1 修订（B1-4.6-C2-C3-DEPLOYMENT-FACTS-R1）**：本轮仅修正两处事实表述——(1) 路径 B / Replay / 路径 A 的 Store missing 行为按 C2-C2 已完成的 fail-closed 语义描述（§5.1、§5.2、§8.1）；(2) ACL 权限范围按 `setup_journal_service_acl.ps1` 实际 DACL 描述（Journal Service、SYSTEM 与 Administrators 保留相应管理权限，Executor 账户被限制），并明确脚本存在≠部署已执行、跨账户拒绝未实测（§2.1、§5.2、§7、§8.2）。未改任何源码/测试/配置/Schema，未运行测试，未冻结部署拓扑。

---

## 0. 结论摘要（先看这里）

1. **用户给出的 D9.1 事实成立，但只属于 D9 预算层**：单节点 Coordinator、Gateway 经 HTTP 访问、Gateway 不直连权威库、Gateway 侧独立 receipt cache。证据在 `docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md` §1/§8/§11、`README.md` §Architecture/§Security。**它不能推导 C2 Journal 与 ExecutionStore 的部署方式**——两层之间没有共享的配置、启动脚本或装配代码。

2. **C2 侧存在一条真实的生产服务装配路径，但只有半条**：
   - Journal Service 有独立进程入口 `journal_service_main.py`，生产身份模式 `require_os_backed=True`，配置驱动，明确是"每个服务进程一个配置、一个 pipe、一个 Journal DB、一个幂等 DB、一把签名密钥"。
   - **恢复侧 `JournalBackedExecutor` 在 `src/` 中没有任何构造点**，只在测试中构造。仓库中不存在"生产 Executor 如何加载配置、注入 store/client/公钥/state"的装配代码。
   - 因此：**"C2 生产部署是怎样的"在当前仓库里没有可执行的答案**；只能给出"服务侧约束 + 测试侧观测 + 设计文档目标"三层证据。

3. **六个 UNKNOWN 全部保持 UNKNOWN**（多 Executor 是否共用 OS 账户 / 共用 Journal / 共用 Store、Gateway↔executor_id 是否唯一、OS 映射生产是否单值、Journal 与 Store 生命周期是否一致）。没有任何生产配置文件、启动脚本或装配代码能回答它们。仓库中唯一被版本控制的"配置类"文件都不属于 C2 Journal 部署；`coordinator-config.json`、`dev-client-keys.json`、`*.sqlite3*` 均被 `.gitignore` 排除。

4. **部署拓扑本身已经"预置"了对多 Executor 的容纳能力，而不是排除它**：服务配置的类型是 `os_identity_to_executor_ids: Mapping[str, frozenset[str]]`（一个 OS 身份可映射多个 executor_id），设计文档 §5.3.5 明确写定一对多需白名单；配置生成器只生成单元素列表，但这只是生成器选择，不是运行时约束。**不能把生成器形状当成生产单 Executor 的证据。**

5. **三项边界是"可选/未实测"而非"已强制"**：B-F2 私钥/DB ACL 未配置 `journal_service_sid` 时只打印警告、不拒绝启动；真实第二 OS 账户的 Named Pipe/文件 ACL 拒绝未实测；多 Executor **进程**共享同一本地库 + 同一 Journal 的组合未实测。因此即便部署看似隔离，也**不能把隔离当作已验证的安全保证**。

6. **决策原则落地**：由于真实部署形态未定，R-A2/R-B/R-C 不能选"只在单 Executor 假设下成立"的方案。报告 §8 给出部署事实→设计影响决策表，§9 列出必须先冻结的部署模型条目。

### 证据等级约定

| 等级 | 含义 |
|---|---|
| `SOURCE_CONFIRMED` | 源码直接可读的结构/分支/字段，静态确认 |
| `TEST_OBSERVED` | 测试中实测到的行为；注明测试的作用域（线程/进程/环境门控） |
| `DOC_ONLY` | 仅设计/实现报告描述，仓库中无对应生产装配或自动化测试 |
| `INFERRED` | 由源码与测试事实推导，未动态复现 |
| `UNKNOWN` | 当前仓库无法确定，不以假设填充 |

---

## 1. 审计范围与排除项

- 纳入：D9.1/D9.3.1/README（作为"此前已确认事实"的来源，但**不作为 C2 生产实现证据**）、E1.9-B/B2/C 设计与实现报告、C2-A/C2-B 冻结文档、`src/online_budget/` 中 Journal Service / Identity / Client / Store / 恢复编排器源码、`scripts/` 部署脚本、`tests/` 中拓扑相关测试。
- 排除：不审计身份校验逻辑正确性（上一阶段已完成）；不运行任何测试；不改任何文件；不把 README 的目标架构描述当成生产实现；不假设单 Executor / 单账户 / 独立 Store。

---

## 2. 任务 A — 进程与身份拓扑

### 2.1 已确认事实

| # | 事实 | 等级 | 证据位置 |
|---|---|---|---|
| A1 | D9 层：一个逻辑 Coordinator 进程拥有权威 SQLite WAL 库；Gateway 只能经 HTTP 访问，不直连库。多个独立 Gateway OS 进程可访问同一 Coordinator。 | `SOURCE_CONFIRMED`（D9 层）+ `TEST_OBSERVED` | `run_coordinator.py:20-40`；`docs/D9.1_SINGLE_NODE_COORDINATOR_IMPLEMENTATION.md` §1、§8；`tests/test_online_coordinator.py:164-211`（两个真实子进程 `gateway-A`/`gateway-B`，各自密钥，竞争同一最终额度） |
| A2 | D9 层 Gateway 身份是 Ed25519 注册密钥，与 C2 的 `executor_id` 不是同一个概念；仓库中无任何 Gateway ID ↔ executor_id 的映射。 | `SOURCE_CONFIRMED` | `docs/D9.1_...` §2.3/§4；`run_coordinator.py:26-40`（`gateways` 来自 `config["gateways"]`）；全仓 grep 无映射代码 |
| A3 | C2 Journal Service 有真实独立进程入口：`python -m online_budget.journal_service_main --config ...`；生产身份恒为 OS-backed（impersonation），`require_os_backed=True`。 | `SOURCE_CONFIRMED` | `src/online_budget/journal_service_main.py:1-15, 70-135`；`journal_service.py:81`；`journal_identity.py:211-236` |
| A4 | 生产 OS 身份来自 Named Pipe 客户端安全上下文（`ImpersonateNamedPipeClient` + `OpenThreadToken`）；进程主令牌路径被限定为 `pid_test_only` 测试模式。 | `SOURCE_CONFIRMED` | `journal_identity.py:171-236, 283-293`；`journal_ipc.py` 中 `identity_mode`；`docs/E1.9_B_IMPLEMENTATION_REPORT.md` §3 决策 1、§9 B-F4 |
| A5 | 服务配置同时持有 `os_identity → allowed executor_id 集合` 与 `executor_id → public_key` 注册表，均为部署期固定、无运行期改写入口。集合类型为 `frozenset[str]`，**一个 OS 身份可对应多个 executor_id**。 | `SOURCE_CONFIRMED` | `journal_service_config.py:3-19, 45-65, 121-140`；`journal_identity.py:302-323` |
| A6 | 配置生成器 `create_journal_service_config.py` 只接受单个 `--executor-id` / `--executor-pubkey`，生成 `{os_identity: [executor_id]}`（单元素列表）。这是**生成器形状**，不是运行时基数限制。 | `SOURCE_CONFIRMED` | `scripts/create_journal_service_config.py:40-46, 80-91` |
| A7 | 管理员 ACL 脚本以**单个** `JournalServiceAccount` 与**单个** `ExecutorAccount` 为参数。`Lock-Dir` 以 `/inheritance:r` 重置 DACL，授予 Journal Service 账户、SYSTEM（`S-1-5-18`）与 Administrators（`S-1-5-32-544`）FullControl，并显式 DENY Executor 账户读/写/删除——**不是"服务账户独占"**；SCRIPT 仅描述方案，**是否已在生产执行并生效未知**。 | `SOURCE_CONFIRMED`（脚本文本）+ `DOC_ONLY`（已实际部署） | `scripts/setup_journal_service_acl.ps1:23-28, 42-61`（DACL 三主体授权 + DENY Executor）；`docs/E1.9_B_IMPLEMENTATION_REPORT.md` §9 B-F2 |
| A8 | ACL 隔离边界是**可选**的：`journal_service_sid` 未配置时服务只打印警告并继续启动，不 fail closed。 | `SOURCE_CONFIRMED` | `journal_service_main.py:45-67, 90-104`；`docs/E1.9_FINAL_ACCEPTANCE.md` §4 表第 9 项 |
| A9 | 恢复编排器 `JournalBackedExecutor` 在 `src/` 中**零构造点**；全部构造发生在 `tests/`（C 集成、真实门禁、snapshot 绑定测试）。生产侧没有配置加载/装配路径。 | `SOURCE_CONFIRMED` | `grep -rn "JournalBackedExecutor(" --include=*.py src/ run_*.py examples/ scripts/` → 无结果；测试侧见 `tests/test_e1_9_c_integration.py`、`tests/test_e1_9_c_real_gate.py`、`tests/test_allocation_snapshot_binding.py` |
| A10 | `run_coordinator.py`（D9）与 `run_web.py`（Web Gateway）都不装配 C2 恢复链。 | `SOURCE_CONFIRMED` | `run_coordinator.py:1-45`、`run_web.py:1-45` |

### 2.2 仅文档描述、未实际实现/验证的架构假设

| # | 假设 | 等级 | 证据位置 | 缺失的实现/验证 |
|---|---|---|---|---|
| A-D1 | "独立 Journal 服务 + 独立 OS 账户（`EXEC_ACCT` / `JRNL_SVC_ACCT`）+ 独立数据目录与密钥权限"是冻结的部署假设。 | `DOC_ONLY` | `docs/E1.9_B2_INDEPENDENT_TRUST_DOMAIN_DESIGN.md` §0、§3.1、§4.1 | 脚本存在，但仓库中无执行记录、无生产配置文件；账户由 ADMIN 在目标主机创建 |
| A-D2 | 一个 OS 账户只允许一个 executor_id（推荐部署）；若允许多个必须有显式白名单，无映射则拒绝。 | `DOC_ONLY`（运行时数据结构支持） | `E1.9_B2_...` §5.3.5；`journal_service_config.py:55, 121-132`；`journal_identity.py:302-323` | 无生产配置能证明实际采用哪种；生成器固定一对一 |
| A-D3 | 三个账户（Executor / Journal 服务 / ADMIN）必须互不相同。 | `DOC_ONLY` | `E1.9_B2_...` §4.1，第 223 行 | 无自动检测；靠 ADMIN 执行脚本 |
| A-D4 | 真实跨账户 ACL 拒绝已具备。 | `DOC_ONLY` 且**报告明确未验证** | `E1.9_B_IMPLEMENTATION_REPORT.md` §0、§4 环境依赖、§6；`E1.9_FINAL_ACCEPTANCE.md` §4 第 9 项 | 需管理员创建第二 Windows 账户后实测；本环境仅验证"当前账户"允许路径 |

### 2.3 当前仓库无法确定的部署事实（保持 UNKNOWN）

| 问题 | 结论 | 原因 |
|---|---|---|
| 多个 Executor 是否共用 OS 账户 | `UNKNOWN` | 无生产配置/启动脚本/装配代码；生成器一对一不证明生产一对一 |
| 一个 Gateway 是否对应唯一 executor_id | `UNKNOWN` | D9 Gateway 身份与 C2 executor_id 无映射代码 |
| OS 身份映射在生产是否单值 | `UNKNOWN` | `os_identity_to_executor_ids` 类型支持多值；实际配置文件被排除在版本控制外 |
| Executor 与 Journal Service 是否在不同 OS 账户 | `UNKNOWN` | ACL 脚本要求分离，但未配置 `journal_service_sid` 时服务照常启动 |
| 是否存在多 Journal Service 实例 | `UNKNOWN` | 入口支持 `--config` 多实例启动，但无编排/注册机制 |
| C2 恢复进程由谁启动、以什么身份运行 | `UNKNOWN` | `JournalBackedExecutor` 无生产构造点 |

---

## 3. 任务 B — Journal 拓扑

### 3.1 已确认事实

| # | 事实 | 等级 | 证据位置 |
|---|---|---|---|
| B1 | 一个 Journal Service 配置 → 一个 pipe 名、一个 Journal DB、一个幂等 DB、一把 Ed25519 签名密钥、一组 allowed SIDs。两个 DB 路径必须不同；相对路径按配置文件所在目录解析。 | `SOURCE_CONFIRMED` | `journal_service_config.py:49-56, 89-103` |
| B2 | 服务启动时执行全前缀 `verify_integrity()`，失败即拒绝服务（fail closed）；这是**每个服务实例**对自己的 DB 做的检查。 | `SOURCE_CONFIRMED` | `journal_service_main.py:106-117`；`journal_service.py:109-116`；`docs/E1.9_B_IMPLEMENTATION_REPORT.md` §4 关键实测 |
| B3 | Journal 是单一哈希链：权威 seq、`prev_digest`、Entry/Checkpoint 签名由服务端计算；客户端不能提供链状态。 | `SOURCE_CONFIRMED` | `journal.py` 追加/验签实现；`E1.9_B2_...` §5.1/§5.4；`docs/E1.9_FINAL_ACCEPTANCE.md` §2.1 P0-2 |
| B4 | **读取接口无 operation 级、无 executor 级隔离**：`get_entry` / `get_checkpoint` / `get_head` / `get_entries_from` / `verify_integrity` 一律只调 `authorize_read(caller)`，该方法只确认 OS 身份在映射表中有键，不绑定 executor_id。 | `SOURCE_CONFIRMED` | `journal_service.py:141-151, 272-333`；`journal_identity.py:325-333`（承接 C2-C3 设计审计任务 A） |
| B5 | 幂等快索引键为 `(operation_id, phase)`，**不含 executor_id**；签名 Journal 回退同样按 `(operation_id, phase)` 查询。 | `SOURCE_CONFIRMED` | `journal_idempotency.py:68-72, 99-103, 134-150` |
| B6 | 写入侧有授权闭环：claim `executor_id` 经 OS 映射授权 → 与 INTENT envelope 一致 → RESULT 继承 INTENT 的 executor_id → 按注册表公钥验 Receipt。 | `SOURCE_CONFIRMED` | `journal_service.py:154-220`；`journal_identity.py:302-323` |
| B7 | 生产服务进程用 impersonation；PID 身份路径仅在显式测试模式下可用。 | `SOURCE_CONFIRMED` | `journal_service_main.py:107, 116`；`journal_ipc.py` `identity_mode`；`E1.9_B_IMPLEMENTATION_REPORT.md` §9 B-F4 |

### 3.2 仅文档描述

| # | 假设 | 等级 | 证据位置 |
|---|---|---|---|
| B-D1 | Named Pipe 创建时 DACL 仅授权 `EXEC_ACCT` 与服务自身；其他本机进程被 OS 拒绝。 | `DOC_ONLY`（实现为 `allowed_client_sids` 列表，可多 SID） | `E1.9_B2_...` §5.3.1；`journal_service_main.py:112-117`；跨账户拒绝未实测 |
| B-D2 | 备份/恢复责任：DB 备份由 ADMIN 或专用备份账户执行；密钥恢复需走固定公钥注册表核对；服务重启后全前缀校验，不信任缓存。 | `DOC_ONLY`（脚本与启动校验存在，备份流程未实现） | `E1.9_B2_...` §4.4；`journal_service_main.py:109-116` |
| B-D3 | Journal `executor_id → public_key` 注册表是"固定公钥注册表"，与 OS 映射同一信任级别。 | `DOC_ONLY`（配置字段存在，但 C2 客户端不使用） | `E1.9_B2_...` §5.3.5/§6.4；`journal_service_config.py:134-140` |

### 3.3 UNKNOWN

| 问题 | 结论 | 原因 |
|---|---|---|
| Journal 是单一全局账本还是每 Executor 独立 | `UNKNOWN` | 配置结构支持两种部署（一个服务实例 / 多个实例），无生产配置或编排代码决定 |
| 多个 Executor 是否访问同一 Journal Service | `UNKNOWN` | `os_identity_to_executor_ids` 可多值，但无运行实例证明 |
| Journal 签名密钥与 DB 的实际生命周期（创建、备份、归档、轮换） | `UNKNOWN` | 设计文档规定 ADMIN 负责，仓库无实现；密钥轮换明确未实现（`E1.9_C_...` §6、`E1.9_FINAL_ACCEPTANCE.md` §4 第 10 项） |
| 历史 Journal DB 是否随 Executor 迁移 | `UNKNOWN` | C2-D 仅解决历史 Allocation Snapshot 内容绑定，不涉及 Journal DB 生命周期 |

---

## 4. 任务 C — ExecutionStore 拓扑

### 4.1 已确认事实

| # | 事实 | 等级 | 证据位置 |
|---|---|---|---|
| C1 | Store 由 `ExecutionStore(database_path)` 构造，路径是调用方参数；生产 `E1Runtime` 在 `executor.py:180` 构造。 | `SOURCE_CONFIRMED` | `executor.py:180`；`execution_store.py:25-35` |
| C2 | `executions` 表没有 executor_id 列；主键 `operation_id`。`e1c_status` 同样无 executor_id；`e1c_meta` 是全局游标。 | `SOURCE_CONFIRMED` | `execution_store.py:31-35`；`journal_backed_executor.py:103-122` |
| C3 | `E1CLocalState` 被强制与 `ExecutionStore` 指向**同一 SQLite 文件**，否则 `A1_DB_MISMATCH` fail closed。即游标与 store 在物理上共库，不是"两个独立 store"。 | `SOURCE_CONFIRMED` | `journal_backed_executor.py:663-678`；`docs/research/B2-3-1-B1-4-6-C2-B-reconciliation-design-freeze.md` §7.1 |
| C4 | Store 与 Journal 是不同存储，无跨存储原子事务；RESULT append 与本地 commit 之间是 Saga 窗口。 | `SOURCE_CONFIRMED` | `execution_store.py:54-76`；`journal_backed_executor.py:585-596`；`docs/E1.9_FINAL_ACCEPTANCE.md` §4 第 3 项 |
| C5 | 共享同一 DB 文件时，两实例并发同 operation_id → 仅一次 dispatch；**各自独立 DB 文件时，即使 executor_id 相同，仍各自 dispatch 一次**（T02 前置条件明确 `ex_a.executor_id == ex_b.executor_id`）。 | `TEST_OBSERVED`（单进程内两线程） | `tests/test_e1_executor_state_scope.py:100-128`（T01）、`140-153`（T02）；`docs/E1.9_C_IMPLEMENTATION_REPORT.md` §4 并发边界声明 |
| C6 | 多 Executor **进程**并发共享同一本地库 + 同一 Journal 的组合未实测；W08/X01 只是单进程内两线程/两编排器。 | `DOC_ONLY` 且明确未验证 | `E1.9_C_IMPLEMENTATION_REPORT.md` §4、§6 |
| C7 | C2 恢复编排器无生产装配；store 路径、client、公钥、state 如何注入由测试夹具决定。 | `SOURCE_CONFIRMED` | 同 A9；`tests/test_e1_9_c_integration.py:190-200` 等 |
| C8 | 仓库内没有 C2 部署配置文件；`.gitignore` 排除 `coordinator-config.json`、`dev-client-keys.json`、`*.sqlite3*`。 | `SOURCE_CONFIRMED` | `.gitignore:6-11`；`git ls-files` 无 C2 service config |

### 4.2 仅文档描述

| # | 假设 | 等级 | 证据位置 |
|---|---|---|---|
| C-D1 | 支持"共享库模式"：需要共享的 Executor 实例指向同一 SQLite 文件；A1 只给共享库并发串行化，不是 G1b。 | `DOC_ONLY`（测试在单进程线程内验证） | `docs/E1.9_IMPLEMENTATION_PLAN.md` §2.1（第 51-55 行）、§9；`E1.9_FINAL_ACCEPTANCE.md` §4 第 1/2/8 项 |
| C-D2 | 本地 `executions` 库归 Executor 所有，Journal 服务对其无任何权限；两信任域单向依赖。 | `DOC_ONLY` | `E1.9_B2_...` §3.2、§4.2 第 240 行、§4.3 第 247 行 |
| C-D3 | BEHIND replay 不把其他 Executor 执行过的 op 写进本 Executor 的 ExecutionStore。 | `DOC_ONLY`（测试 W05 固化此语义） | `E1.9_C_IMPLEMENTATION_REPORT.md` §6 第 166 行；`docs/research/...C2-B...` §7.2 第 194 行 |

### 4.3 UNKNOWN

| 问题 | 结论 | 原因 |
|---|---|---|
| Store 是 Coordinator 集中还是 Executor 本地 | `UNKNOWN`（C2 语境） | D9 Coordinator 有集中权威库，但那是预算层；C2 Store 路径由调用方传入，无生产装配 |
| 多个 Executor 是否共用同一 SQLite 文件 | `UNKNOWN` | 共享/独立两种模式都被设计与测试支持；无生产配置决定 |
| Store 的创建、注入、恢复、备份由谁负责 | `UNKNOWN` | 设计文档把 Journal 侧备份给 ADMIN，Executor 侧 store 无对应运维脚本 |
| 是否存在部署配置证明 Store ↔ Executor 唯一归属 | `UNKNOWN` | schema 无 executor_id，构造参数无归属校验（承接 C2-C3 任务 B） |
| Journal 与 Store 生命周期是否一致 | `UNKNOWN` | 两者独立存储、独立配置、独立文件；无统一生命周期管理 |

---

## 5. 任务 D — 三条恢复路径的部署含义

### 5.1 三条路径与部署耦合点

**统一的 Store missing 语义（C2-C1/C2-C2 已完成，R1 修正）**：Journal RESULT 恢复必须与已有 ExecutionStore 记录进行核对。Store 行缺失、字段缺失或内容不一致时 fail closed；不自动 INSERT、不调用 `restore_completed`、不重新 Dispatch、不重签 Receipt，也不推进恢复游标。证据：`journal_backed_executor.py` `_reconcile_recovered_with_store()`（747-818，Store 无行 → `RECOVERY_STORE_MISSING`，显式注释 "H1' forbids auto-inserting one"）、`_reconcile_existing_record()`（694-745，Store 无行 → `RECONCILIATION_STORE_MISSING`，`:706` "no INSERT, no ``restore_completed``"）；`execute_with_journal()` 路径 B（`:993-996`，核对通过后才 `put_status`/`set_sync`）；`_replay_behind()`（`:896-905`，每条 RESULT 先核对再写 state，失败整事务回滚）。

| 路径 | 当前实现（承接 C2-C1/C2-C2 + R1 修正） | 部署拓扑敏感性 | 结论 |
|---|---|---|---|
| **A：本地幂等命中直接返回** | `get_status` 命中后**仍执行 `E1CLocalState` 与 `ExecutionStore` 的四字段核对**（`_reconcile_existing_record`，`:975-978`），一致才返回原 Receipt；Store 行缺失/字段缺失/内容不一致一律 fail closed，不 INSERT、不 Dispatch。命中路径不再调用 Receipt 验签，也不比较当前进程身份。 | `e1c_status` 与 `executions` **同库同主键**，且无 executor_id 列。若多个 Executor 共用该库，`operation_id` 相同即命中同一份本地状态；若库独立，则由文件系统隔离。共享库还共享 `e1c_meta` 全局游标。 | 身份校验在三条路径中**全部缺失**；四字段核对只证明内容一致，不证明归属或当前调用者有权恢复。共享库会放大影响面。 |
| **B：local is None，从 Journal RESULT 恢复** | 先验证 Journal RESULT（`get_entry` → `recover_result_from_entry`，单一 `_pubkey` 验签，`intent_executor_id` 取自 entry 自述），**再核对现有 Store 行**（`_reconcile_recovered_with_store:993-996`）；核对通过后才写 state/游标。Store 行缺失或不一致 → fail closed，**不 INSERT、不调用 `restore_completed`、不 Dispatch、不重签、不推进游标**。 | 若多 Executor 共用 Journal Service，读取接口只做 `authorize_read`，**任何已映射 OS 身份可读任意 operation_id 的 RESULT**；若每 Executor 独立 Journal，则部署层排除了跨 Executor 可见性。 | 共享 Journal 时，R-A2/R-B/R-C 缺口直接暴露；独立 Journal 时缺口仍在，但由部署边界掩盖，**不能当作代码已保证**。Store missing 的自动补写风险已由 C2-C2 消除；剩余缺口是身份/归属，不是自动补写。 |
| **C：Replay（BEHIND）** | `get_entries_from(last_applied_seq+1)` 逐 seq 校验链/checkpoint/INTENT-RESULT/原始 Receipt；**每条 RESULT 都执行 `ExecutionStore` 核对**（`_reconcile_recovered_with_store:902-905`），通过后才写 `E1CLocalState`；任意一条 Store 行缺失/不一致 → 抛错，**整个本地 `write_transaction` 回滚**（含此前前缀条目的 state 写入），游标不推进。不写其他 Executor 的 `ExecutionStore` 行。 | 共享 Journal 时 Replay 会遍历到**其他 Executor 的 RESULT**，并对每条做 Store 核对；共享 Store 时游标共享，推进游标会影响所有共享者。 | 跨 Executor RESULT "读得到、逐条核对、但按设计不落库"是当前语义；是否需要按 executor_id 过滤，取决于目标部署模型。fail-closed 整事务回滚已由 C2-C2 实现，非部署假设。 |

### 5.2 哪些风险由部署排除、哪些必须由代码保证

**可能被部署拓扑排除（但当前均未证实）**：
- 每 Executor 独立 Journal Service + 独立 Store + 独立 OS 账户 → 路径 B/C 的跨 Executor RESULT 可见性由存储与端点隔离排除。
- 按 ACL 设计意图：限制 Executor 账户访问 Journal 私钥、配置与数据库；Journal Service、SYSTEM 与 Administrators 保留相应管理权限。但**该 ACL 是否已在实际部署环境执行并生效，目前未知**——脚本存在不等于部署已执行；`journal_service_sid` 未配置时服务启动逻辑可能仅发出警告，不能把它视为强制拒绝条件；尚无跨账户拒绝访问的实测证据；不能据此认定 R-A2 已解决。

**必须由代码保证（不因部署而消失）**：
- `authorize_read` 不绑定 executor_id：即便单 Executor 部署，读取授权仍不构成"有权恢复这个 operation"的证明。
- Store 与 state 均无 executor_id：即便独立文件部署，"这个文件属于谁"仍是配置事实，不是代码验证事实。
- 单一 `_pubkey` 客户端验签：无论 Journal 是否共享，客户端都没有按 executor_id 选公钥的可信注册表。
- 幂等命中跳过 Receipt 验签但仍执行四字段内容核对：无论部署形态，"本地有记录且内容一致"都不等于"当前调用者有权读取"。
- ACL 限制 Executor 账户、保留 Journal Service / SYSTEM / Administrators 管理权限，但脚本存在≠部署已执行；`journal_service_sid` 未配置时可能仅警告、不构成强制拒绝；跨账户拒绝未实测：部署边界本身不是默认生效的保证，不能据此认定 R-A2 已解决。

### 5.3 顶层判断

> **D9 的多 Gateway 事实不能用来证明 C2 的多 Executor 能力**：D9 验证的是"两个 Gateway 进程共享一个预算 Coordinator"，C2 验证的是"单进程内两线程共享一个 Store 的串行化"。二者进程模型、身份模型、存储模型都不同。当前仓库既没有"多 Executor 进程 + 共享 Journal + 共享 Store"的实测，也没有"生产单 Executor"的配置证据。**两条路都不能假设。**

---

## 6. 部署拓扑图

下图把"已确认"与"UNKNOWN"分开画。实线 = 源码/测试确认存在的连接；虚线 = 设计文档描述但未证实；问号 = 仓库无法确定。

```mermaid
flowchart TB
    subgraph D9["D9 预算层（已确认，与 C2 无装配连接）"]
        COORD["Coordinator 单进程<br/>权威 SQLite WAL<br/>HTTP :8765"]
        GW1["Gateway OS 进程 A"]
        GW2["Gateway OS 进程 B"]
        CACHE["Gateway-local<br/>receipt cache"]
        GW1 -->|HTTP 签名请求| COORD
        GW2 -->|HTTP 签名请求| COORD
        GW1 --> CACHE
        GW2 --> CACHE
    end

    subgraph C2["C2 恢复层（本报告审计对象）"]
        ADMIN["ADMIN<br/>建账户 / ACL / 备份"]
        EXEC["Executor 进程<br/>IV??: 是否多实例? 是否与 Gateway 同进程?"]
        ORCH["JournalBackedExecutor<br/>⚠ src 中无生产构造点"]
        STORE["ExecutionStore + E1CLocalState<br/>同一 SQLite 文件<br/>schema 无 executor_id"]
        JSVC["Journal Service 独立进程<br/>require_os_backed=True<br/>一配置 / 一 pipe / 一 DB / 一幂等库 / 一密钥"]
        ACL["B-F2 ACL<br/>⚠ 未配置则只警告"]
    end

    ADMIN -.->|DOC_ONLY: 建 EXEC_ACCT / JRNL_SVC_ACCT| EXEC
    ADMIN -.->|DOC_ONLY: 设 DACL| ACL
    ADMIN -.->|DOC_ONLY: 备份/恢复| JSVC
    EXEC --> ORCH
    ORCH --> STORE
    ORCH -->|JournalClient claim| JSVC
    JSVC --> ACL
    AUTH["读: authorize_read 仅查映射有键<br/>写: claim→OS映射→公钥验签→INTENT/RESULT 追加"]
    JSVC --- AUTH

    COORD -.->|"❓ 无共享配置/装配代码"| EXEC
    GW1 -.->|"❓ Gateway ID ↔ executor_id 无映射"| EXEC
```

对应的纯文本视图（便于无 Mermaid 渲染环境阅读）：

```text
[D9]  Gateway-A(OS进程) ──HTTP──┐
[D9]  Gateway-B(OS进程) ──HTTP──┼─▶ Coordinator(单进程) ─▶ 权威 SQLite WAL
[D9]  Gateway-local receipt cache (与 Coordinator DB 分离)
                    ⋮ 无共享配置 / 无装配代码 / 无身份映射（UNKNOWN）
[C2]  Executor(OS进程?) ─▶ JournalBackedExecutor ─▶ ExecutionStore + E1CLocalState
                                  │                     （同一 SQLite 文件，无 executor_id）
                                  │ JournalClient(executor_id=claim)
                                  ▼
[C2]  Journal Service(独立进程, OS-backed) ─▶ Journal DB + Idempotency DB + Ed25519 私钥
       读取：authorize_read（仅查 OS 身份有映射）
       写入：claim → OS 映射 → 公钥验签 → INTENT/RESULT 权威追加
       ACL：配置则强制；未配置只警告；跨账户拒绝未实测
       ADMIN：建账户 / 设 DACL / 备份（DOC_ONLY）
```

**拓扑图的关键不确定性（不得在图上自行补全）**：
- Executor 进程数量、OS 账户、是否与 Gateway 同进程：全部 UNKNOWN。
- Journal Service 实例数量、是否多 Executor 共用：UNKNOWN。
- Store 文件数量、是否共享：UNKNOWN。
- 唯一可确认的"物理约束"：单个 Journal Service 配置内只描述一套 DB/密钥/pipe；单个 Executor 的 state 与 store 必须同文件。

---

## 7. 与 D9.1 已知事实的关系（防止误用）

| D9.1 事实 | 对 C2 是否成立 | 说明 |
|---|---|---|
| 单节点 Coordinator 拥有权威 DB | 仅 D9 成立 | C2 Journal Service 是**另一个**独立进程与 DB；无共享配置 |
| 多 Gateway OS 进程访问同一 Coordinator | 仅 D9 成立 | `tests/test_online_coordinator.py:164` 为 D9 预算竞争，不是 C2 RESULT 恢复 |
| Gateway 不直连权威 DB | 仅 D9 成立 | C2 Executor 侧 store 由 Executor 自己持有；Journal DB 按 ACL 设计限制 Executor 账户访问、由 Journal Service / SYSTEM / Administrators 管理，但部署是否生效未知 |
| Gateway 侧独立 receipt cache | 仅 D9 成立 | C2 的 `E1CLocalState` 与 `ExecutionStore` 是同库，不是独立 cache |
| "单节点"可推导"单 Executor" | **不成立** | D9 单节点指 Coordinator；Gateway 明确多进程。C2 无对应实测 |

---

## 8. 对 R-A2 / R-B / R-C 设计选择的影响（决策表）

### 8.1 用户给定的决策映射（逐条核对后成立）

| 部署事实 | 对设计的影响 | 本报告状态 |
|---|---|---|
| 多 Executor 共用 OS 身份 | R-A2 不能仅凭 OS 身份唯一确定 executor | **配置结构已支持此情形**（`frozenset[str]`）；设计 §5.3.5 要求白名单；生产是否如此 UNKNOWN → 设计必须正面支持 |
| 多 Executor 共用 Journal | 必须定义跨 Executor RESULT 的读取与 Replay 语义 | **读取接口当前无隔离**（B4）；Replay 会遍历全链（§5.1 路径 C）→ 必须定义 |
| 多 Executor 共用 Store | R-B 需要显式持久化归属或等价可信绑定 | **schema 无归属列**（C2）；共享库时游标也共享（C3）→ 必须显式绑定 |
| 每个 Executor 独立 Store | 可评估部署级绑定，但仍需可信验证 | 共享/独立均未被生产配置证明；C2-C2 已取消恢复路径的 `restore_completed` 自动 INSERT（Store 缺失即 fail closed），但 Store 归属与当前调用者身份仍无校验 → 仍需 R-A2/R-B 代码验证 |
| 客户端持有多个 Executor 公钥 | R-C 需要可信注册表和密钥轮换机制 | 客户端当前单一 `_pubkey`；服务端注册表存在但不延伸；轮换未实现 → 必须设计 |

### 8.2 本报告新增的部署事实→设计影响

| 部署事实（已确认） | 对 R-A2/R-B/R-C 的额外影响 |
|---|---|
| `JournalBackedExecutor` 无生产构造点 | R-A2/R-C 若要落地，必须先定义**新的生产配置入口**：executor_id claim、客户端公钥注册表、store 路径、state 注入都目前只在测试夹具中出现。否则任何"身份锚点"都没有可信装载位置。 |
| ACL 未配置只警告、跨账户拒绝未实测 | R-A2 不能把"OS 身份来自 pipe"直接等同于"部署隔离已生效"；必须定义 ACL 未配置时的 fail-closed 策略或明确接受该风险。 |
| 一个 OS 身份可映射多个 executor_id（配置与运行时均支持） | R-A2 的目标模型不能写成"OS 身份单值映射"作为普遍前提；要么显式选择单值部署约束并冻结，要么设计支持白名单内多 executor 的读取/恢复授权。 |
| `E1CLocalState` 与 Store 强制同库 | R-B 的归属绑定若只加在 `executions` 上，`e1c_status`/`e1c_meta` 仍无归属；共享库场景下游标跨 Executor 污染需一并处理。 |
| 幂等键 `(operation_id, phase)` 无 executor 维度 | R-B 若采用共享 Journal，需明确 operation_id 全局唯一是否由部署保证；否则幂等冲突检测与跨 Executor RESULT 恢复会互相干扰。 |
| Store 独立文件时相同 executor_id 仍 dispatch 两次（T02） | 不能把"executor_id 相同"当作"store 归属相同"的证据；R-B 必须是显式绑定，不能靠 ID 相等推断。 |
| Journal 与 Store 无跨存储原子事务 | R-A2/R-B 的检查点必须放在本地写事务之前，且不能声称跨存储原子性；失败时保留现场 fail closed。 |

### 8.3 三项设计的"最小部署依赖"判断（不预设方案）

- **R-A2**：无论目标部署是单还是多 Executor，都需要一个**可信的"当前恢复进程 → 可恢复 executor 集合"**来源。若选择"OS 身份单值映射"作为约束，必须同时在部署契约中冻结"禁止多值映射"并让服务 fail closed；若选择支持白名单，则必须定义白名单内跨 executor 恢复的合法性边界。
- **R-B**：Store 归属不能靠"文件路径不同"或"字段相等"推断。独立 Store 部署可用部署绑定降低风险，但仍需代码验证；共享 Store 部署必须持久化归属或等价可信绑定，并覆盖 `e1c_meta` 全局游标。
- **R-C**：客户端不能继续用单一 `_pubkey`。若服务端注册表可复用，需明确其是否进入客户端信任域（服务配置 ≠ 客户端配置）；密钥轮换当前未实现，若目标部署支持轮换，必须先设计信任窗口。

---

## 9. 进入设计冻结前必须先解决的部署事实问题

以下问题不是"实现细节"，而是决定 R-A2/R-B/R-C 目标模型形态的前置项。建议由部署方书面确认，而非由代码推导：

| # | 必须先冻结的部署模型条目 | 为什么必须先定 |
|---|---|---|
| D-1 | 目标部署是"每 Executor 独立 Journal Service + 独立 Store + 独立 OS 账户"，还是"多 Executor 共享 Journal / Store"？ | 决定 R-B 是部署绑定还是持久化归属；决定是否需要跨 Executor RESULT 过滤 |
| D-2 | OS 身份 → executor_id 在生产中是单值还是白名单多值？ | 决定 R-A2 能否用 OS 身份单独确定 executor |
| D-3 | Gateway 与 Executor 是否同一进程/同一 OS 账户？Gateway ID 是否唯一对应 executor_id？ | 决定 R-A2 能否复用 D9 Gateway 身份；当前无映射代码 |
| D-4 | Journal Service 与 Executor 是否实际分账户、`journal_service_sid` 是否必填？ | 决定 ACL 能否作为 R-A2 的部署前提；未配置时必须 fail closed 还是明确接受风险 |
| D-5 | Store 由谁创建、注入、备份、恢复？是否有统一生命周期管理？ | 决定 R-B 绑定的写入点位于构造期、配置期还是 schema 层 |
| D-6 | 客户端验签公钥来自服务端同一注册表还是独立可信配置？是否支持轮换？ | 决定 R-C 的信任根与轮换窗口设计 |
| D-7 | 恢复请求者身份是否允许由客户端 claim 提供，还是必须 OS-backed 且不可伪造？ | 直接决定 R-A2 的锚点类型（承接 C2-C3 设计审计 §9 首要项） |
| D-8 | 历史 RESULT / Journal DB 的归档与可用性责任方是谁？ | C2-D 仅解决历史 Snapshot 内容绑定，未覆盖 Journal DB 生命周期 |

**冻结顺序建议**：D-1 → D-2/D-3/D-4 → D-5/D-6 → D-7/D-8。R-A2/R-B/R-C 的契约冻结应在 D-1..D-6 有书面答案之后；否则任何方案都隐含单 Executor 或未证实的部署假设。

---

## 10. 边界声明

- 本报告是**只读源码与文档审计**：未修改代码、测试、Schema、配置；未运行任何测试。原始 DEPLOYMENT-FACTS 审计阶段未创建分支或提交；R1 仅以独立提交修订本报告两处事实表述，未改任何生产代码、未冻结部署拓扑。
- 所有控制流结论均为源码确认或基于源码/测试的推导；**未动态复现任何身份攻击、恢复路径或跨进程场景**。
- 不声称 R-A2/R-B/R-C 已实现、H1′ 已解除、ACL 隔离已生效、跨账户拒绝已实测、多 Executor 场景已支持。
- 不把 D9.1 的多 Gateway 结论外推到 C2 Journal/ExecutionStore；不把 README 的目标架构描述当成生产实现；不为填补 UNKNOWN 而假设单 Executor、单账户或独立 Store。
- "已确认事实"只确认结构与测试观测，不等于生产部署实践；生产配置文件不在版本控制内，本报告无法验证。
- 本阶段到此停止，不冻结 R-A2/R-B/R-C 方案，不进入 C3/C4/C5 实现，等待部署方对 §9 条目的书面确认后另行开阶段。
