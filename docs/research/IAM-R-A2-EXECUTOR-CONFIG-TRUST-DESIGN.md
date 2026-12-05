# IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN

**阶段类型**：生产装配前置设计冻结（只读审计；不写生产代码，不改仓库，不运行测试，不切换分支，不提交/推送）
**日期**：2026-12-05
**仓库**：`kaikai-cao/online-agent-budget-lab`（本地发布仓 `D:\Research\_publish\online-agent-budget-lab`）
**R-A2 参考源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`
**当前 checkout**：`p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` @ `2f7dc3494db1fb59e168157512e083029293138b`

> 本报告的结论是设计判定，不是已实现、已部署或已实测的事实。凡未由源码/测试/文档直接支持者，一律标 `UNKNOWN` 或 `DESIGN_REQUIRED`。

---

## 1. Git 基线与只读门禁

| 检查项 | 任务包预期 | 实测结果 | 判定 |
|---|---|---|---|
| 工作仓 | `D:\Research\_publish\online-agent-budget-lab` | `git rev-parse --show-toplevel` 同路径 | PASS |
| 当前分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` | 同名 | PASS |
| 当前 HEAD | `2f7dc3494db1fb59e168157512e083029293138b` | 同 SHA | PASS |
| 远端引用 | 需实测 | `git ls-remote --heads origin <branch>` = `2f7dc34…` | PASS，与本地 HEAD 一致 |
| worktree / index | 需干净 | `git status --short --branch` 仅有 `## 分支` 行 | PASS |
| 基线对象 | `305a7d6…` 可读 | `git cat-file -t` = `commit`；subject `R-A2-R1-R3-F1: full executions row snapshot in replay rollback test` | PASS |
| 两线关系 | 未预设 | `merge-base(HEAD, 305a7d6) = 2f7dc34…`；`HEAD..305a7d6` = 19 提交；`305a7d6..HEAD` = 0 | **基线是当前 HEAD 的后代，不在当前 checkout 中** |
| 上游追踪引用 | 需实测 | `git rev-parse @{u}` → `fatal: upstream branch not stored as a remote-tracking branch` | 既有现象，**本次未修复** |
| `.git/AUTO_MERGE.lock` | 保留不触碰 | 存在，0 字节，mtime `Dec 4 12:08` | **未触碰** |

**取证方式（`ARCH` + 方法事实）**：因基线不在当前 checkout，全部源码、测试、脚本与 C2-C3 设计文档均通过 `git show 305a7d6:<path>` 只读读取；未执行 `git switch`、`git checkout`、`fetch`、`pull`、`add`、`commit`、`push`；未运行任何测试或部署脚本；未修改仓库内任何文件。

**门禁结论**：只读边界成立，允许进入设计分析。报告本体写在仓库外 `D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN.md`。

---

## 2. 现有源码事实（SRC）

以下均为基线 `305a7d6` 的直接源码/测试事实，行号基于该提交。

| # | 事实 | 等级 | 证据 |
|---|---|---|---|
| SRC-1 | Journal Service 存在真实生产入口 `journal_service_main.py`：加载配置 → 可选 ACL 启动门禁 → `JournalService(require_os_backed=True)` → `NamedPipeServer(allowed_sids=config.allowed_client_sids)`。服务侧生产装配**存在**。 | `SRC` | `journal_service_main.py:70-135` |
| SRC-2 | `journal_service_sid` 未配置时 ACL 门禁**仅打印警告并继续启动**，不是 fail closed。 | `SRC` | `journal_service_main.py:45-67, 90-104` |
| SRC-3 | Named Pipe 生产身份来自 `ImpersonateNamedPipeClient` + `OpenThreadToken`（`identity_mode="impersonation"`），请求体不提供身份；`pid_test_only` 仅测试。 | `SRC` | `journal_ipc.py:473-505, 588-601`；`journal_identity.py:214-236` |
| SRC-4 | `IdentityAuthorizer.authorize()` / `authorize_read()` 以调用者 OS SID 为唯一主键查 `executor_id_for_sid()`；请求方 `executor_id` 只做相等性核对，不是信任来源。 | `SRC` | `journal_identity.py:298-332`；`journal_service_config.py:244-265` |
| SRC-5 | `ServiceConfig.from_dict()` 强制 SID→`frozenset[str]` 基数为 1；SID 是主键；`executor_public_keys` 必须覆盖被引用的 executor_id。 | `SRC` | `journal_service_config.py:113-141` |
| SRC-6 | Executor 侧 `JournalBackedExecutor.__init__` 强制 `identity_binding`，但 `require_production_identity` 默认 `False`；源码注释明确写 `PRODUCTION_WIRING_ABSENT -- no such entry point exists in this repo`。 | `SRC` | `journal_backed_executor.py:664-686` |
| SRC-7 | `from_config_file()` 是生产边界装载器：要求 `service_sid` 为专属 SID（非 SYSTEM/Admins/broad）、非空完整 SID 语法；`allowed_sids` 必须**恰好**等于 `(service_sid,)`；随后调用 `verify_private_file()`，任何 ACL 失败 fail closed。 | `SRC` | `journal_identity.py:558-696` |
| SRC-8 | `from_config_file()` 调用 `verify_private_file()` 时**只传 `allowed_sids` 与 `forbidden_write_sids`，未传 `forbidden_read_sids`**；也未传 `principal_allowlist`。 | `SRC` | `journal_identity.py:688-692` |
| SRC-9 | `dacl_problems()` 默认 allow 主体白名单 = `allowed_sids + SYSTEM + Administrators`；任何不在白名单的 allow ACE（含 Executor SID、Everyone）被拒；DENY ACE 仅接受 `expected_deny_sids` 中且同时覆盖读写位的主体；无法解析的 ACE 一律失败。 | `SRC` | `journal_fileacl.py:274-369` |
| SRC-10 | `read_dacl()` 把 NULL DACL 表示为 `{S-1-1-0: GENERIC_ALL}`（从而被白名单拒绝）；`GetNamedSecurityInfoW` 取到 owner SID 但 `DaclView` **不保存 owner**；未检查 PROTECTED_DACL 标志，继承 ACE 只作为普通 ACE 参与策略判断。 | `SRC` | `journal_fileacl.py:149-252` |
| SRC-11 | `verify_private_file()` 从 `forbidden_read_sids + forbidden_write_sids` 去重构造 `expected_deny_sids`。 | `SRC` | `journal_fileacl.py:371-395` |
| SRC-12 | `restrict_to_sids()` 可设置 PROTECTED DACL、移除继承 ACE、给 allow 主体 `GENERIC_ALL`、给 deny 主体 DENY 掩码。 | `SRC` | `journal_fileacl.py:397-460` |
| SRC-13 | `setup_journal_service_acl.ps1` 对 `ConfigDir` 与 `StateDir` 执行 `/inheritance:r`，授予 Service SID + SYSTEM + Administrators FullControl，并**显式 DENY Executor SID `(RX,D,W)`**。脚本注释要求以 Service 账户在锁定的 ConfigDir 内生成配置。 | `SRC` | `scripts/setup_journal_service_acl.ps1:42-61` |
| SRC-14 | `create_journal_service_config.py` 生成 `os_identity_to_executor_ids = {args.os_identity: [args.executor_id]}`，`--os-identity` 的帮助文本是 `DOMAIN\user`（**账户名，不是 SID**）；基线源码/脚本中**没有** `LookupAccountName` 等账户名→SID 转换。 | `SRC` | `scripts/create_journal_service_config.py:40-46, 80-91`；全仓 grep 无转换实现 |
| SRC-15 | `ServiceConfig` 与 Executor 本地配置均无 `config_version` / `deployment_id` / `schema_version` 字段。 | `SRC` | `journal_service_config.py:48-69`；`journal_identity.py:558-696`；`git grep` 无结果 |
| SRC-16 | `executions` 表 9 列，无 `executor_id` 归属列（R-B 未做，属本任务边界之外）。 | `SRC` | `execution_store.py:31-40, 132` |
| SRC-17 | 所有 `from_config_file()` 的测试都用 `mock.patch` 替换 `verify_private_file`；`dacl_problems` 单测使用注入的 `{sid: mask}` 映射。**没有任何测试用真实 Windows 文件 DACL 验证“Executor 可读不可写”**。 | `TEST` | `test_c2_c3_r_a2_r1_local_identity_trust.py:165`；`..._r2_hardening.py:145-238`；`..._r3_service_sid_rollback.py:83, 169-203` |
| DOC-1 | D2 已冻结 M2：每 Executor 独立 Journal Service/DB/幂等库/密钥配置/Store/state；Executor 与 Service 分属不同 OS 账户（DEPLOY-UNKNOWN）。 | `DOC` | `B2-3-1-B1-4-6-C2-C3-identity-store-key-design.md §1.1-1.5` |
| DOC-2 | 已冻结原则：“配置文件内容正确 ≠ 配置来源可信”；摘要只检漂移、不认证进程；根信任在部署方 ADMIN。 | `DOC` | 同上 `§6.1, §6.4` |
| DOC-3 | 部署事实审计明确：脚本存在 ≠ 部署已执行；跨账户 ACL 拒绝未实测；恢复侧无生产构造点。 | `DOC` | `B2-3-1-B1-4-6-C2-C3-deployment-facts.md §2.1 A7/A9, §2.3, §5.2` |

---

## 3. M2 双账户进程拓扑

```mermaid
flowchart TB
    subgraph ADMIN["可信部署主体 ADMIN（人工/部署管道）"]
        M["部署清单 manifest<br/>deployment_id / version / 双边 digest<br/>ADMIN 签名"]
        GEN["生成 Service 配置<br/>与 Executor 本地映射"]
        ACL["icacls / PowerShell<br/>设置 PROTECTED DACL"]
        M --> GEN --> ACL
    end

    subgraph SVC["Journal Service 进程（jrnl_svc_acct）"]
        SC["Service 私有配置<br/>journal_service_sid<br/>os_identity_to_executor_ids<br/>executor_public_keys<br/>签名密钥 / DB 路径"]
        JS["JournalService<br/>IdentityAuthorizer"]
        NP["NamedPipeServer<br/>impersonation 模式"]
        DB[("Journal DB / 幂等 DB")]
        SC --> JS --> NP
        JS --> DB
    end

    subgraph EXE["Executor 进程（exec_acct）"]
        EC["Executor 本地映射配置<br/>sid_to_executor_id<br/>可读 / 不可写"]
        IB["ExecutorIdentityBinding<br/>from_config_file() → for_production()"]
        JBE["JournalBackedExecutor<br/>_require_local_identity()"]
        ST[("ExecutionStore + E1CLocalState")]
        EC --> IB --> JBE --> ST
    end

    NP <-->|"Named Pipe：OS 身份由 ImpersonateNamedPipeClient + OpenThreadToken 提供<br/>pipe DACL = allowed_client_sids"| JBE

    ADMIN -.->|"安装到 Service 私有目录"| SC
    ADMIN -.->|"安装到 Executor 独立目录"| EC

    OS["操作系统内核 / LSA<br/>提供真实 token SID"] -.->|"Service 进程 token"| JS
    OS -.->|"Executor 进程 token"| IB
    OS -.->|"pipe 客户端安全上下文"| NP

    SIGN["已签名 Journal Entry<br/>INTENT / RESULT 的 executor_id<br/>seq / prev_digest / checkpoint"] -.->|"Service 签名，Executor 只读验证"| JBE
```

**三类身份来源必须严格区分（`ARCH`，依据 SRC-3/SRC-4/SRC-7/SRC-17/DOC-1）**：

| 来源 | 提供什么 | 谁消费 | 不能证明什么 |
|---|---|---|---|
| 操作系统 token | Service SID、Executor 进程 SID、pipe 客户端 SID | Service `authorize*`；Executor `resolve()` | 不能证明这个 SID 有权操作哪个 executor_id（需映射） |
| 配置文件 | SID→executor_id 映射、Service SID、公钥、路径、版本 | 双方启动时加载 | 不能证明此刻进程是谁；不能证明文件由可信主体生成 |
| 已签名 Journal Entry | `executor_id`、`seq`、`prev_digest`、checkpoint | Executor 恢复/执行路径 | 不能证明本地执行进程的 OS 身份；需与本地 SID 解析结果比对 |

**明确不混同（`ARCH`）**：

1. **Service Named Pipe 调用者认证**回答“连到 pipe 的 OS 身份是谁”，由 `ImpersonateNamedPipeClient` 提供，受 pipe DACL `allowed_client_sids` 约束；它授权 Journal 读写。
2. **Executor 本地进程身份认证**回答“当前 Executor 进程自己是谁”，由 `ProcessIdentityProvider.authenticate()` 读取本进程 token 获得，用于 `resolve()` 得出本地 executor_id，并与已签名 INTENT 的 `executor_id` 比较。
3. 两者是两个独立信任判断；pipe 认证通过**不能**替代本地绑定，本地绑定通过也**不能**替代 pipe 授权。当前代码分别实现了两者（`SRC-3`、`SRC-6`），但只有 Service 侧有生产装配点（`SRC-1`、`SRC-6`）。

**谁启动谁（`UNKNOWN` / `DOC`）**：部署脚本注释要求 Service 以 `jrnl_svc_acct` 由服务宿主/计划任务启动（`DOC`）；Executor 由谁启动、以何种账户运行、是否由同一部署主体管理，仓库无证据（`UNKNOWN`，见 `deployment-facts.md §2.3`）。

---

## 4. Service / Executor 配置生命周期

### 4.1 Service 配置

| 字段 | 语义 | 生成 | 写入 | 读取 | 变更 |
|---|---|---|---|---|---|
| `journal_service_sid` | Service 专属 SID，acl/信任锚点 | ADMIN | ADMIN | Service 启动（`SRC-1/2`） | 重启 + 重新分发（`DOC-2`） |
| `os_identity_to_executor_ids` | Executor SID → 唯一 executor_id | ADMIN（**输入必须是 SID，见 SRC-14**） | ADMIN | Service `authorize*` | 单值强校验，重启（SRC-5） |
| `executor_public_keys` | executor_id → Ed25519 公钥 | ADMIN | ADMIN | Service 验签 | 重启；轮换属 R-C（`DOC`） |
| `allowed_client_sids` | pipe DACL 允许的调用者 SID | ADMIN | ADMIN | NamedPipeServer（SRC-1） | 重启 |
| 签名/验签密钥、DB 路径 | 密钥与存储位置 | ADMIN | ADMIN | Service | 重启 |

Service 私有配置目录与 StateDir：当前脚本授予 Service+SYSTEM+Administrators FullControl、DENY Executor（SRC-13）。该脚本是否已执行 `UNKNOWN`（DOC-3）。

### 4.2 Executor 本地配置

| 字段 | 语义 | 状态 |
|---|---|---|
| `sid_to_executor_id` | Executor 进程 SID → 唯一 executor_id | 已实现（`SRC-7`） |
| `service_sid` | 要校验的 Journal Service SID（由调用方传入，不从 DACL 推断） | 已实现（`SRC-7`） |
| `deployment_id` / `config_version` | 双边绑定与防重放 | **不存在，DESIGN_REQUIRED**（SRC-15） |
| `service_config_digest` / 清单签名 | 来源认证 | **不存在，DESIGN_REQUIRED**（SRC-15、DOC-2） |
| 文件路径/部署方式 | 建议独立目录（见 §5/§6） | DESIGN_REQUIRED |

### 4.3 八个必答问题

1. **配置由谁生成？** 由可信部署主体 ADMIN（人或发布管道）在可信环境生成；Service 与 Executor 运行时都不生成映射（`ARCH` + DOC-2）。当前 `create_journal_service_config.py` 是 ADMIN 侧生成辅助脚本（SRC-14）。
2. **生成依据什么可信输入？** ① 由 ADMIN 从 OS/LSA 查询得到的真实账户 SID（不可用账户名，见 SRC-14）；② 经审批的部署清单，登记 SID ↔ executor_id ↔ 公钥 ↔ Service 实例；③ 部署版本号。当前脚本用 `DOMAIN\user` 作键，**不满足生产输入要求**（DESIGN_REQUIRED）。
3. **谁能写入？** ADMIN 部署主体；SYSTEM/Administrators 作为平台 TCB 实际拥有 FullControl（SRC-13）。Service 和 Executor 均不应有写权限（DESIGN_REQUIRED）。
4. **谁能读取？** Executor 自身 SID 必须能读（这是“可读”的真实 ACL 要求）；Service SID 建议可读写校验（可选）；SYSTEM/Administrators 可读写；其他 Executor SID 不可读（DESIGN_REQUIRED）。
5. **Executor 如何获得配置？** 安装期由 ADMIN 将文件放入 Executor 可读目录；进程启动时经 `from_config_file()` 加载（SRC-7）。**不要**依赖 Service 私有目录传递（见 §5 方案 A）。
6. **如何防止 Executor 自己修改映射？** 文件与目录使用 PROTECTED DACL、禁用继承；Executor SID 仅有 Read/Execute 位，无 Write/Delete/WRITE_DAC/FullControl；Executor 账户非管理员；加载时做 ACL 形状校验 + digest 校验（`ARCH` + DESIGN_REQUIRED）。
7. **如何防止替换成另一份“有效但不属于当前部署”的配置？** 文件 digest 只能证明内容一致，**不能证明来源**；必须由 ADMIN 信任根签名的部署清单认证双边 digest、deployment_id、版本与 SID 映射（DOC-2 + DESIGN_REQUIRED）。这是本任务的验收重点 2。
8. **更新时如何避免短暂不一致？** 采用共享 `deployment_id` + 单调 `config_version` 的两阶段发布：ADMIN 先发布清单与两份配置（旧版保留）→ 两端启动时各自校验清单签名、双边 digest 与版本 → 任一侧不一致则 fail closed 不启动 → 确认双端就绪后废弃旧版本；旧配置重放由单调版本 + 清单撤销拒绝（DESIGN_REQUIRED）。

---

## 5. 三种方案对比

### 方案 A：Service 私有目录复用

沿用 `setup_journal_service_acl.ps1` 的 Service-only 目录策略（SRC-13）。

- **Executor 能否读取？不能。** 脚本对 ConfigDir/StateDir 授予 Service+SYSTEM+Admins FullControl，并显式 DENY Executor SID `(RX,D,W)`；DENY 优先于 ALLOW。
- **与 `from_config_file()` 是否兼容？不兼容。** `from_config_file()` 要求 `allowed_sids == (service_sid,)`（SRC-7），且 `dacl_problems()` 的默认 allowlist 只允许 Service SID + SYSTEM + Administrators（SRC-9）。要让 Executor 读，必须给 Executor SID 一个 allow ACE，这会同时被 (a) 突破默认 allowlist、(b) 突破 `allowed_sids==(service_sid,)` 束缚——两者都是当前 fail-closed 契约。若不加 allow ACE，Executor 实际读不到文件。
- **结论**：`REJECT`。这不是“配置一下就行”，而是当前 ACL 契约与部署脚本的结构性矛盾。

### 方案 B：独立 Executor 配置目录（推荐）

为 Executor 映射配置建立独立目录（例如 `C:\ProgramData\OnlineBudget\executor-identity`），由 ADMIN 写入，目标 Executor 只读。

- **Executor 能否读取？能（设计要求）。** 目录需 `(RX)` 供遍历，文件需 Read 位；且**不能**对 Executor SID 放 DENY ACE（DENY 会抵消 Read）。
- **Executor 能否修改？不能。** 文件与目录均无 Write/Delete/WRITE_DAC/FullControl；PROTECTED DACL 阻断父目录继承重开；非管理员账户运行。
- **SYSTEM/Administrators：** 平台 TCB，实际持有 FullControl（SRC-9 允许其出现在 allow ACE；但按 SRC-7/R3 不能充当 `service_sid`）。
- **其他 Executor 能否读取？不能。** 其他 Executor SID 不在 allowlist，且应列入 `forbidden_read_sids` / `expected_deny_sids`。
- **与 `verify_private_file()` 策略是否匹配？当前不匹配，需接口契约变更（见 §8）。** 当前默认 allowlist 会拒绝 Executor SID 的 Read ACE；必须扩展为显式区分 `allowed_read_sids` 与 `allowed_write_sids`，并保持 `service_sid` 为独立信任锚点。**注意：这一变更属于后续实现任务，本阶段只冻结契约。**
- **结论**：`RECOMMENDED`，前提是 §8 接口契约与 §7 绑定设计被批准。

### 方案 C：受保护的配置交付机制

由可信部署组件在安装时交付配置，或由受信任服务提供经认证的配置材料（例如签名配置目录、认证配置服务）。

- **信任边界**：需要一个额外的可信组件作为配置来源，并对交付内容签名/认证；Executor 仍需本地 OS 身份绑定来使用配置。
- **完整性与更新**：组件负责版本、撤销、双边一致性，能更强地证明来源真实性。
- **代价**：引入新组件、新的密钥托管/分发与可用性责任；当前仓库没有该组件，也没有 IPC 或密钥管理系统可复用（除 Ed25519 原语外）。
- **结论**：`DEFER`。来源真实性问题可由 ADMIN 签名清单这一轻量机制解决（归入方案 B 的绑定部分），不必现在引入新服务。若未来出现多主机集中配置需求，再复评 C。

### 对比表

| 维度 | A Service 私有目录 | B 独立 Executor 目录（推荐） | C 受保护交付 |
|---|---|---|---|
| Executor 可读 | `NO`（DENY ACE） | `YES`（需契约变更） | `YES` |
| Executor 不可写 | `YES` | `YES` | `YES` |
| 与当前 `from_config_file()` | 不兼容 | 需扩展接口 | 需扩展接口 + 新组件 |
| 来源真实性 | 未解决 | ADMIN 签名清单解决 | 组件签名解决 |
| 新增信任根 | 无 | ADMIN 签名密钥（DESIGN_REQUIRED） | 新组件 + 密钥托管 |
| 最小可行 | 否（读不到） | **是** | 否（过度） |

---

## 6. ACL 权限矩阵

### 6.1 文件/目录权限矩阵（设计目标，非现状）

图例：`R` = 允许 Read 位；`W` = 允许 Write 位；`F` = FullControl（`GENERIC_ALL`，包含 R+W+WRITE_DAC+DELETE）；`D` = 显式 DENY；`—` = 无 ACE；`U` = Unknown。

| 主体 \ 对象 | Service 私有配置目录 | Service 私有配置文件 | StateDir / DB | **Executor 配置目录** | **Executor 配置文件** |
|---|---|---|---|---|---|
| Journal Service SID | `F` | `F` | `F` | `R`*（可选校验） | `R`*（可选校验） |
| Executor 自身 SID | `D`（现状 SRC-13） | `D` | `D` | `R` + 目录 `RX`（**必须**） | `R`（**必须**），无 W / 无 DENY |
| 其他 Executor SID | `U`（脚本只接单个 Executor） | `U` | `U` | `D` / `—` | `D` / `—` |
| SYSTEM (`S-1-5-18`) | `F` | `F` | `F` | `F` | `F` |
| Administrators (`S-1-5-32-544`) | `F` | `F` | `F` | `F` | `F` |
| ADMIN 部署账户 | `U`（可能经 Administrators） | `U` | `U` | `W`/`F`（安装期） | `W`/`F`（安装期） |
| Everyone / Authenticated Users / Users / CREATOR OWNER | `—`（脚本 `inheritance:r`） | `—` | `—` | `—` | `—` |
| 继承 ACE | 禁止（PROTECTED） | 禁止 | 禁止 | **禁止（PROTECTED）** | **禁止（PROTECTED）** |

\* Service SID 读取 Executor 配置是**建议的可选校验能力**，不是运行时必需；若采用，必须在接口契约中显式列为 `allowed_read_sids`，不能塞进当前 `allowed_sids`（后者语义是“被信任锚定的 Service SID”，SRC-7）。

### 6.2 “Executor 可读、不可写”必须是实际 ACL 语义

这是本阶段验收重点 1。冻结要求（`DESIGN_REQUIRED`，依据 SRC-9/10/11/13/17）：

1. Executor SID 在**文件 DACL** 中持有 Read 位（`FILE_GENERIC_READ` 或 `GENERIC_READ`），在**目录 DACL** 中持有 Traverse/Execute 位——仅文档声明“只读”不算。
2. Executor SID **不得**持有任何 Write 位（`FILE_GENERIC_WRITE` / `GENERIC_WRITE` / `FILE_WRITE_DATA` / `GENERIC_ALL`），也不得持有 `DELETE` / `WRITE_DAC` / `TAKE_OWNERSHIP`。
3. **不得**对 Executor 自身 SID 放置 DENY ACE：DACL 中 DENY 先于 ALLOW，会抵消第 1 条的 Read。当前 `setup_journal_service_acl.ps1` 的 DENY 只能留在 Service 目录，不能照搬到 Executor 配置目录。
4. DACL 必须是 PROTECTED（`/inheritance:r` + `PROTECTED_DACL_SECURITY_INFORMATION`），防止父目录后续授权把 Write 泄漏回来。`read_dacl()` 目前**不检查该标志**（SRC-10），需纳入后续接口契约。
5. NULL DACL 必须 fail closed（当前 `read_dacl()` 已表示为 Everyone:GENERIC_ALL，SRC-10）。
6. 未知 ACE 类型必须 fail closed（当前已实现，SRC-9）。
7. **证据边界**：现有测试全部 mock `verify_private_file` 或用注入映射（SRC-17），因此上述 ACL 语义**从未被真实 Windows 多账户测试验证**。列为 Windows 实测必做项（§11）。

---

## 7. 配置完整性与绑定设计

### 7.1 内容摘要绑定

对两份配置分别做规范化序列化后计算 sha256 digest（`ARCH`，可沿用 `canonical_digest` 思路，DOC-2）。

- **能证明**：两份配置内容未被逐字节改动；双方加载的是同一份规范化内容；更新前后差异可检测。
- **不能证明**：配置由可信主体生成；生成时间；是否被替换成“另一份合法但不属于当前部署”的配置；签名者的身份；当前进程是谁。
- **谁认证 digest**：必须由 **ADMIN 信任根签名**的部署清单认证，而不是由配置自身互相引用（DOC-2 + DESIGN_REQUIRED）。

### 7.2 部署版本绑定

两份配置共享 `deployment_id` 与单调 `config_version`（SRC-15：当前字段不存在）。清单包含：`deployment_id`、`config_version`、`service_config_digest`、`executor_config_digest`、`journal_service_sid`、SID→executor_id 映射集合、适用时间窗（可选）、ADMIN 签名。双方启动时都校验：清单签名 → 本侧 digest 匹配 → 对侧 digest 与版本匹配。

### 7.3 身份映射绑定（双边一致）

必须同时满足（`ARCH` + DESIGN_REQUIRED）：

```
ServiceConfig.journal_service_sid
    == Executor 配置加载时传入的 service_sid
ServiceConfig.os_identity_to_executor_ids[executor_sid]
    == ExecutorIdentityBinding 的 sid_to_executor_id[executor_sid]
    == 已签名 INTENT.executor_id（运行时由 _require_local_identity 核对，SRC-6）
```

- 两侧都必须是**单值**映射（SRC-5 已对 Service 侧强制；Executor 侧由 SRC-7 的 `for_production` 单值语义保证）。
- 仅“两份配置各自合法”**不够**：攻击者可同时替换两份为另一部署的合法配置。必须由清单签名的 `deployment_id` + 双边 digest 绑定，把两份配置钉在同一个经认证的部署实例上（验收重点 3）。

### 7.4 更新、轮换与重放

| 场景 | 处理 |
|---|---|
| 版本不一致 | 任一侧检测到清单/版本/digest 不一致 → fail closed，不启动/不恢复；由 ADMIN 重新分发一致配置 |
| 旧配置重放 | 单调 `config_version` + 清单签名 + 旧版本撤销；旧 digest 不再被清单认证 |
| 部分更新 | 旧配置保留至双端确认；新版本清单发布后以“双端同时通过校验”为切换点；切换前不混用 |
| 密钥轮换（属 R-C） | 公钥变更须在同一清单版本中双边分发；历史验证窗口由 R-C 冻结，本任务不扩展 |
| 热替换 | **禁止**；配置进程内不可变，变更须重启（DOC-2） |

### 7.5 推荐最小可行方案

**方案 B + ADMIN 签名清单**（不引入新 IPC/KMS）：

1. ADMIN 在可信环境生成一份清单并签名（Ed25519，复用现有原语；私钥由 ADMIN 保管，DESIGN_REQUIRED）。
2. 清单认证两份配置 digest、`deployment_id`、`config_version`、SID 映射与 Service SID。
3. Service 与 Executor 启动时各自：读取清单 → 验签 → 校验本侧配置 digest → 校验对侧 digest/版本/映射一致性 → 不一致 fail closed。
4. 清单与两份配置一同由 ADMIN 安装；Executor 侧放入独立只读目录（§5/§6）。

这已经覆盖验收重点 2 与 3；不需要额外的配置服务。

---

## 8. `from_config_file()` 接口契约（设计冻结，不改代码）

> 以下是**后续实现规范**，不是当前接口的既成事实。当前接口见 SRC-7/8。

### 8.1 建议参数语义

```
from_config_file(
    path,
    *,
    service_sid: str,                    # 信任锚点：唯一真实 Journal Service SID（外部可信输入）
    allowed_read_sids: tuple[str, ...],  # 允许持有 READ allow ACE 的主体
    allowed_write_sids: tuple[str, ...], # 允许持有 WRITE/FullControl allow ACE 的主体
    forbidden_read_sids: tuple[str, ...] = (),
    forbidden_write_sids: tuple[str, ...] = (),
    expected_deny_sids: tuple[str, ...] = (),
    manifest: ...,                       # ADMIN 签名清单（来源认证，DESIGN_REQUIRED）
) -> ExecutorIdentityBinding
```

| 参数 | 语义 | 冻结规则 |
|---|---|---|
| `service_sid` | 唯一 Service SID 信任锚点，**不由 DACL 推断** | 必填、完整 SID 语法、非 SYSTEM/Admins/broad（保持现状 SRC-7） |
| `allowed_read_sids` | 允许 Read ACE 的主体集合 | 必须包含当前 Executor SID；可包含 Service SID；SYSTEM/Admins 作为平台 TCB 另计 |
| `allowed_write_sids` | 允许 Write/FullControl ACE 的主体 | **不得包含 Executor SID、Service SID、broad principals**；应仅含 ADMIN 部署主体 |
| `forbidden_read_sids` | 禁止 Read 的主体 | 其他 Executor SID + broad principals；当前实现完全未传该参数（SRC-8），必须补齐 |
| `forbidden_write_sids` | 禁止 Write 的主体 | Executor SID（自身）+ 其他 Executor + Service SID + broad principals |
| `expected_deny_sids` | 允许出现 DENY ACE 的主体 | 由 `forbidden_*` 构造（SRC-11），**不得包含需读取的主体**；DENY 掩码须同时覆盖读写（SRC-9） |
| `principal_allowlist` | allow ACE 主体白名单 | 由 `allowed_read_sids + allowed_write_sids + WELL_KNOWN_ALLOW_SIDS` 显式构造，不再用默认 |
| Owner | 文件 owner | `read_dacl()` 当前丢弃 owner（SRC-10）；后续应要求 owner ∈ {ADMIN 部署主体, Administrators, SYSTEM}，否则 fail closed |
| NULL DACL | 现状已按 Everyone:GENERIC_ALL 拒绝（SRC-10） | 保持 fail closed |
| 继承 ACE | `read_dacl()` 不检查 PROTECTED（SRC-10） | 新增：要求文件与目录均为 PROTECTED DACL |
| DENY ACE | 仅 `expected_deny_sids` + 双读写位（SRC-9） | 保持；Executor 自身不得有 DENY |
| 未知 ACE | 一律失败（SRC-9） | 保持 |

### 8.2 五个必答问题

1. **Executor 配置文件是否允许 Executor SID 出现在 Read ACE？** **必须允许**，且这是“可读”的真实 ACL 语义（§6.2）。当前契约的默认 allowlist 会拒绝它（SRC-9），因此接口必须扩展。
2. **Executor SID 是否必须禁止出现在 Write ACE？** **必须**。`allowed_write_sids` 不含 Executor SID，且 `forbidden_write_sids` 显式含之；两者同时检查。
3. **Service SID 是否应当能读取 Executor 配置？** **建议可以**（部署期/启动期双边校验），但作为**可选** `allowed_read_sids` 成员；它不能代替 `service_sid` 信任锚点，也不能写。
4. **`expected_deny_sids` 应如何构造？** 由 `forbidden_read_sids ∪ forbidden_write_sids` 去重构造（沿用 SRC-11 的语义），包含其他 Executor SID 与 broad principals；**排除**需要读取的 Executor 自身 SID 与 Service SID，避免 DENY 抵消 Read。
5. **当前 `allowed_sids` 单参数是否足够？** **不足**。它同时承担三种互斥语义：被信任锚定的 Service SID、DACL allow 主体白名单、以及隐式的读权限含义；且无法区分 Read/Write。因此**不能**简单把 Executor SID 加进 `allowed_sids`——那会破坏 `allowed_sids == (service_sid,)` 的绑定（SRC-7）、把 Executor 提升到 Service 的 allow 语义、并且仍不区分读写。必须拆分为上表参数。

---

## 9. 威胁与失败场景

| # | 场景 | 攻击者能力 | 影响 | 检测机制 | fail-closed 行为 |
|---|---|---|---|---|---|
| T1 | Executor 配置被其他账户修改 | 取得写权限的普通账户 | 映射被改成另一 executor_id，本地身份被冒用 | digest 与清单不符；ACL 中出现越权 allow ACE；owner 非信任主体 | 加载失败，进程不启动/不恢复 |
| T2 | 配置被替换为另一 Executor 的映射 | 能替换文件的账户 | 跨 executor 身份冒充 | 清单签名的 `deployment_id` + 双边 digest + SID 映射核对 | 拒绝加载；清单未认证则 fail closed |
| T3 | Service/Executor 配置版本不一致 | 部分更新、回滚、部署失误 | 两侧对同一 SID 得出不同 executor_id | `config_version` / 双边 digest 比对 | 任一侧不一致即拒绝启动；不混用新旧配置 |
| T4 | Executor SID 映射到多个 executor_id | 配置篡改或部署错误 | claim 可任选 executor_id | `for_production` 单值语义（SRC-7）；清单映射核对 | 配置加载拒绝 |
| T5 | Service SID 映射到多个 executor_id | 配置篡改或部署错误 | Service 授权不确定 | `ServiceConfig.from_dict` len==1（SRC-5） | 服务拒绝启动 |
| T6 | 配置缺失/损坏/权限过宽/无法读取 | 删除、截断、改 DACL、占目录 | 无法绑定身份，或读到被控内容 | `strict_json_loads`、完整 SID 语法、ACL 策略、PROTECTED 检查 | `LOCAL_CONFIG_UNREADABLE` / `PARSE_ERROR` / `ACL_UNSAFE`，全部 fail closed |
| T7 | 旧配置被恢复使用 | 拿到备份文件 | 绕过新版本策略/撤销 | 单调 `config_version` + 清单签名 + 撤销列表 | 旧清单不被认证 → fail closed |
| T8 | SYSTEM/Administrators 或部署主体被滥用 | 平台 TCB 或 ADMIN 凭据泄露 | 可写任意配置，绕过 ACL 边界 | 清单签名 + 审计日志（**当前无审计实现，UNKNOWN**） | 代码层不能阻止 TCB；须依赖 ADMIN 凭据管理与外部审计；**不声称已防住** |
| T9 | Executor 通过父目录继承拿到 Write | 后续管理员放宽父目录 DACL | 配置可被静默改写 | PROTECTED DACL 检查（当前 SRC-10 缺失，DESIGN_REQUIRED） | 未标记为 PROTECTED 则 fail closed |
| T10 | DENY ACE 抵消 Executor Read | 部署脚本误用 Service 目录策略（SRC-13） | Executor 读不到配置 | 加载时显式校验 Executor SID 有 Read 且无 DENY | `LOCAL_CONFIG_ACL_UNSAFE` |

---

## 10. 推荐方案与决策理由

1. **推荐方案 B（独立 Executor 配置目录）+ ADMIN 签名清单绑定**。
2. **不选 A**：当前脚本对 Executor 显式 DENY，Executor 读不到；要读就必须违反 `from_config_file()` 的两条 fail-closed 约束（SRC-7/9）。这是结构性不兼容，不能靠参数调整绕过。
3. **不选 C**：来源真实性由 ADMIN 签名清单即可解决；引入受保护配置服务会新增组件、密钥托管与可用性责任，超出“最小可行”要求。`DEFER` 到未来集中配置需求出现时复评。
4. **目录与 ACL 设计原则**：Service 私有配置/StateDir 与 Executor 配置目录物理分离；PROTECTED DACL、禁用继承；Executor SID 仅 Read（目录 RX），无 Write/DELETE/WRITE_DAC；其他 Executor SID 拒绝；broad principals 一律拒绝；SYSTEM/Administrators 作为平台 TCB 保留 FullControl，但不能充当 `service_sid`；不得对需读主体放 DENY ACE。
5. **配置生成与部署责任主体**：ADMIN（可信部署主体）。生成输入是 OS 查询得到的真实 SID + 经审批的部署清单；Service 与 Executor 运行时都不得写配置。当前生成脚本的账户名主键（SRC-14）必须在实现阶段改为 SID 主键。
6. **绑定方式**：ADMIN 签名清单认证 `deployment_id`、`config_version`、双边 digest、SID 映射、Service SID；两端启动时都验签并交叉核对；不一致 fail closed；单调版本防重放。
7. **需要真实 Windows 验证的事项**：见 §11。

**总体判定**：`DESIGN_REQUIRED` — 设计可冻结，但**当前源码接口与部署脚本不满足**方案 B 的 ACL 契约；本阶段未做任何修改。

---

## 11. 未决问题和 Windows 实测清单

### 11.1 未决（`UNKNOWN` / `DESIGN_REQUIRED`）

| 项 | 等级 | 说明 |
|---|---|---|
| Journal Service 与 Executor 真实账户分配 | `UNKNOWN` | 无生产配置；脚本存在 ≠ 部署执行（DOC-3） |
| 谁启动 Executor、以何账户 | `UNKNOWN` | 恢复侧无生产构造点（SRC-6） |
| 生产 SID 映射是否单值 | `UNKNOWN` | 代码强制单值（SRC-5），但真实配置不可见 |
| ACL 是否已在生产执行 | `UNKNOWN` | 脚本执行记录缺失；未配置时仅警告（SRC-2） |
| ADMIN 签名密钥的托管、 custody 与撤销 | `DESIGN_REQUIRED` | 清单信任根的具体形态未冻结 |
| `from_config_file()` 接口拆分 | `DESIGN_REQUIRED` | §8 契约需实现任务包落地 |
| owner / PROTECTED 检查 | `DESIGN_REQUIRED` | `read_dacl()` 当前不提供（SRC-10） |
| 配置生成脚本改 SID 主键 | `DESIGN_REQUIRED` | 当前账户名主键无法与 SID 授权链对接（SRC-14） |
| `deployment_id` / `config_version` 字段 | `DESIGN_REQUIRED` | 当前不存在（SRC-15） |
| 跨存储原子性、备份恢复流程 | `OUT_OF_SCOPE` / `UNKNOWN` | 属 R-B；不声称跨存储原子性 |

### 11.2 Windows 实测清单（后续实现阶段必做）

1. 创建独立 `jrnl_svc_acct` / `exec_acct`，查询真实 SID，确认与清单一致。
2. 以 `exec_acct` 身份尝试**读取**配置：必须成功（验证 Read ACE + 目录 traverse 是真实 ACL 语义，而非文档声称）。
3. 以 `exec_acct` 身份尝试**写入/删除/改名/改 DACL**：必须全部失败。
4. 以第二个 Executor 账户尝试读取：必须失败。
5. `icacls` 检查文件与目录均为 PROTECTED DACL、无继承 ACE、无 broad principal allow ACE。
6. 对 Executor SID 的 DENY ACE 场景：验证会抵消 Read 并使加载 fail closed。
7. NULL DACL、过宽 DACL、未知 ACE 类型：加载必须 fail closed。
8. 真实 Named Pipe 连接下，验证 `ImpersonateNamedPipeClient` 得到的 SID 与本地 `ProcessIdentityProvider` 得到的 SID 分别进入各自判断，不被互相替代。
9. 双边清单验签、digest 交叉核对、版本不一致、旧配置重放、部分更新：逐项验证 fail closed。
10. 配置更新/回滚/服务重启后，确认双端映射一致且旧版本不可再被认证。
11. SYSTEM / Administrators 的实际 FullControl 行为：确认其可写但**不能**充当 `service_sid`（源码已强制，SRC-7，需真实 DACL 场景复核）。
12. 上述测试当前**均未执行**；mock 测试（SRC-17）不能替代。

---

## 12. 后续生产装配阶段的明确输入条件

只有以下条件全部满足，才允许创建生产装配实现任务包：

1. **设计冻结通过**：本报告经独立审查并冻结方案 B + ADMIN 签名清单绑定。
2. **接口契约批准**：§8 的 `from_config_file()` 拆分获批准；明确不得用“把 Executor SID 加进 `allowed_sids`”的捷径。
3. **信任根确定**：ADMIN 签名密钥的托管、签名对象（清单字段集合）、撤销与轮换流程写成独立冻结项。
4. **配置生成脚本修订**：`create_journal_service_config.py` 及新增的 Executor 配置生成器必须以 SID 为主键，接受真实 SID 输入（SRC-14）。
5. **字段落地**：`deployment_id` / `config_version` / 双边 digest 字段进入实现任务包（SRC-15）。
6. **ACL 契约实现**：owner 检查、PROTECTED 检查、`forbidden_read_sids` 传递、显式 `principal_allowlist`；脚本新增 Executor 目录的 PROTECTED DACL 设置，**不得**对 Executor 自身放 DENY ACE。
7. **生产装配点定义**：明确谁启动 Executor、以何账户、如何注入 store/client/公钥/state，并设置 `require_production_identity=True`；在此之前 `PRODUCTION_WIRING_ABSENT` 仍是事实（SRC-6）。
8. **真实 Windows 验收计划**：§11.2 全部项目进入验收清单；在此之前不得声称 ACL 隔离、跨账户身份或来源真实性已验证。
9. **边界不变**：不改 R-B / R-C / C2-C1 / C3/C4/C5；不声称跨存储原子性、exactly-once 或形式化安全。

---

## 边界声明

- 本报告只做设计判定；**未修改**源码、测试、脚本、配置或任何既有冻结文档；**未创建**生产装配入口；**未运行**测试或部署脚本；**未切换分支、提交、推送、合并或重写历史**；`AUTO_MERGE.lock` 未触碰。
- 仓库状态在报告生成前后均为：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，HEAD `2f7dc34…`，`git status --short --branch` 仅显示分支行。
- “签名/摘要/DACL 形状”均按其在源码中的真实语义描述；未把 `verify_private_file()` 的 DACL 形状检查写成来源认证，也未把 mock 测试写成真实 Windows 验证结果。
- 完成后**停止**，等待独立审查与冻结；不进入生产装配实现，不进入 R-B/R-C。
