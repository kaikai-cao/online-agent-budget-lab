# IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R2

**信任根、抗回滚、双边更新与历史证据专项审查**
**日期**：2026-12-05
**性质**：纯只读设计审查；不实现功能，不改源码/测试/脚本/配置，不切分支，不提交推送，不运行测试，不冻结全部设计。
**上游报告**：`D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R1.md`（2026-12-05 19:54，28387 字节）
**R-A2 参考源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`
**当前 checkout**：`p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` @ `2f7dc3494db1fb59e168157512e083029293138b`

> 证据等级：`SRC` 固定源码事实（路径+符号+行号均对应基线 `305a7d6`）；`TEST` 测试源码断言；`TEST-RUN` 本轮实际运行结果；`ARCH` 设计方案或逻辑推论；`UNKNOWN` 缺乏证据；`TODO` 尚未实现。
> **本轮未运行任何测试，报告不含 `TEST-RUN`。** 所有源码行号来自 `git show 305a7d6:<path>`；当前 checkout 的 `2f7dc34` 是基线的**祖先**（相差 19 提交），其文件内容不得当作 R-A2 基线源码。凡涉及 Windows 有效权限、跨进程持久化、硬件/远程单调状态者一律保留 `UNKNOWN` 或 `DESIGN_REQUIRED`，不以设计推断替代实测。

---

## 1. Git 基线与只读门禁

| 检查项 | 预期 | 实测 | 判定 |
|---|---|---|---|
| 工作仓 | 发布仓 | `D:/Research/_publish/online-agent-budget-lab` | PASS |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` | 同名 | PASS |
| HEAD | `2f7dc3494db1fb59e168157512e083029293138b` | 同 SHA | PASS |
| 远端分支 SHA | 需实测 | `git ls-remote --heads origin <branch>` = `2f7dc34…`，与本地一致 | PASS |
| 基线对象 | `305a7d6…` | `git cat-file -t` = `commit` | PASS |
| 祖先关系 | 需实测 | `HEAD` 是基线祖先（YES）；基线是 HEAD 祖先（NO）；`merge-base = 2f7dc34…`；`HEAD..305a7d6` = 19，`305a7d6..HEAD` = 0 | PASS；基线不在 checkout 中 |
| worktree / index | 需干净 | `git status --short --branch` 仅分支行；`git diff --cached --stat` 与 `git diff --stat` 均空 | PASS |
| R1 报告 | 需存在 | `D:/Research/_publish/IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R1.md`，28387 字节 | PASS |
| R2 报告 | 需新建 | 执行前不存在 | PASS |
| `AUTO_MERGE.lock` | 保留 | 存在，0 字节，mtime `Dec 4 12:08` | **未触碰** |

取证方式：全部源码经 `git show 305a7d6:<path>` 只读读取。未执行 `switch`/`checkout`/`fetch`/`add`/`commit`/`push`，未运行测试或部署脚本，报告写在仓库外。

---

## 2. R1 结论复核

| R1 结论 | R2 复核 | 变化 |
|---|---|---|
| 方案 B（独立 Executor 配置目录 + ADMIN 签名清单） | 维持为推荐基线；本轮补其信任根/状态机/激活/历史模型 | 保留，附条件（见 §9-7） |
| 签名清单 + 信任根全部为 `TODO` | 维持。基线无清单/信任根/版本字段；本轮进一步确认 Journal 签名体系也无 `key_id`/密钥历史 | `SRC` 强化 |
| 仅加 `config_version` 不能防回滚，需外部单调锚点 | 维持并细化：锚点的抗回滚能力按攻击者能力分级（§3.2）；ACL、签名、单调状态、硬件/远程是四种不同保证 | `ARCH` 细化 |
| `from_config_file()` 契约需拆分读写语义 | 维持；本轮不重复 ACL 矩阵，仅引用 R1 §5 | 不变 |
| 历史 Journal 验证属 R-C 边界，不推进 | 维持；本轮只**审查边界与证据包**，不实现 R-C、不宣称 H1′/H2 解除 | 不变 |

**源码基线关键事实（供后续所有结论引用）**：

- `journal.py:221-244` `AuthorityJournal.__init__(signing_key, verify_key)` 只接收**单一** `verify_key` 对象并赋给 `self._verify_key`；无 key_id 查表、无密钥历史、无撤销状态（`SRC`）。
- `journal.py:108-124` `_ENTRY_FIELDS` 为固定 9 字段 `{seq, prev_digest, operation_id, phase, executor_id, envelope, payload_digest, entry_digest, entry_signature}`；**无** `key_id`、`deployment_id`、`config_version`、时间戳（`SRC`）。
- `journal.py:36-43` 源码注释明确：分离存储只提供组件隔离与检测就地篡改，**不证明抗回滚**；真正抗回滚需要独立信任域（远程服务、独立 OS 主体、WORM 或单调锚点），且"那是部署要求，不是本文件能断言的属性"（`SRC`）。
- `journal.py:497-517` `entries_from()` 读取全部行、逐条 `_verify_entry()`、交叉核对 helper `seq` 与签名内 `seq`，按签名 seq 过滤排序（`SRC`）。
- `journal.py:520-570` `_verify_entry()` 校验字段集、seq 类型、phase、digest 格式、`operation_id` 绑定、`payload_digest`、`entry_digest`，最后 `_verify(self._verify_key, entry_signature, ...)`（`SRC`）。
- `journal_service.py:85-87, 101-109` Service 从 `config.journal_verify_key_b64` 装载唯一验签公钥并构造 `AuthorityJournal`（`SRC`）。
- `journal_service_config.py:55` `journal_verify_key_b64: str` 是单一公钥字段；`journal_service_config.py:198-215` 出现的 `key_id → public_key` 属于 **Allocation trust coordinator 的 trusted_keys**，与 Journal Entry 签名密钥无关，不得混用（`SRC`）。
- `journal_client.py:66-70, 181-196` 仅 RPC 调用 `verify_integrity`/`get_entries_from`；`journal_client.py:198-207` `_entry_result()` 只检查 `phase`/`idempotent` 形状，**客户端不验签**（`SRC`）。
- `canonical.py:80-84` `verify_signature()` 为 Ed25519 验签原语（`SRC`）。

---

## 3. 信任根与抗回滚

### 3.1 A1：信任根存储模型比较

| 维度 | A 本机 ACL 保护信任根文件 | B Windows 保护存储/服务管理信任根 | C TPM/硬件单调状态 | D 远程认证服务 |
|---|---|---|---|---|
| 首次安装 | ADMIN 带外写入，PROTECTED DACL，owner=Administrators/SYSTEM（`ARCH`） | ADMIN/安装器写入 Service 独占存储（`ARCH`） | 配置 sealed key / NV 单调计数器（`ARCH`） | Executor 预置服务公钥/CA（`ARCH`） |
| 谁能读 | Executor 只读（`ARCH`） | Executor 经 IPC 查询，不持有可写副本（`ARCH`） | 经 TPM 接口（`ARCH`） | 在线查询（`ARCH`） |
| 谁能替换/更新 | ADMIN 独占写；SYSTEM/Admin 可强制替换（`ARCH`） | 仅 Service 主体写（`ARCH`） | 硬件策略控制，OS 管理员受策略约束（`ARCH`/`UNKNOWN`） | 远程服务签发/撤销（`ARCH`） |
| Executor 如何验证 | 启动读根 + `key_id` 取公钥验清单（`ARCH`，`TODO`） | 经 Service 返回验签材料（`ARCH`，`TODO`） | 经 TPM 取公钥/单调值（`ARCH`，`TODO`） | 在线验清单与版本（`ARCH`，`TODO`） |
| 本机 Admin/SYSTEM 能力 | 可任意替换 → 不能防（`ARCH`） | 仍可强制（TCB），但缩小普通账户面（`ARCH`） | 受 PCR/策略约束，程度 `UNKNOWN` | 本机失陷不影响服务判断，但可阻断联网/伪造本地结果（部分，`ARCH`） |
| 整机磁盘镜像恢复 | 可能回滚（快照含旧根+旧版本）→ 不保证（`ARCH`） | 仍可能回滚，除非存储独立信任域（`UNKNOWN`） | 单调计数器不随镜像回滚 → 能抗（`ARCH`/`UNKNOWN`） | 服务状态独立 → 能抗回滚，但可用性依赖网络（`ARCH`/`UNKNOWN`） |
| 运行不可用 | fail closed（`DESIGN_REQUIRED`） | fail closed（`DESIGN_REQUIRED`） | fail closed（`DESIGN_REQUIRED`） | 离线 fail closed；引入可用性风险（`DESIGN_REQUIRED`） |
| 部署/运维复杂度 | 低（`ARCH`） | 中（Service 需参与每次启动验证，`ARCH`） | 高（硬件依赖、跨平台、运维，`ARCH`） | 最高（可用性、密钥托管，`ARCH`） |
| 当前实现 | `TODO`（基线无信任根） | `TODO` | `TODO` | `TODO` |

**不强行选最复杂方案**。对本研究系统（单机 M2 双账户原型），最小可行是 A；C/D 仅在需要抗整机快照/管理员失陷时才升级，且属 `DESIGN_REQUIRED` 新阶段。

### 3.2 A2：抗回滚模型（按攻击者能力分级）

图例：能=该能力下可达成；不能=在推荐方案 A 的 ACL/签名/单调锚点正确装配前提下不可达成；前提破坏=装配前提不成立时结论失效。

| # | 攻击者能力 | 回滚配置 | 回滚 `min_config_version` | 伪造签名 | 系统能否检测 | 来源真实性 | 等级 |
|---|---|---|---|---|---|---|---|
| 1 | 普通账户可读写普通配置目录 | 不能（正确 ACL 下无写权） | 不能（信任根 Executor 只读） | 不能 | 验签/digest 失败 | 保持 | `ARCH` |
| 2 | 其他 Executor 访问自己配置目录 | 不能读则不能写；仅 READ 过宽仍不能写 | 不能 | 不能 | DACL 形状检查（**仅形状，非有效访问**，`SRC` `journal_fileacl.py:274-395`） | 保持（前提：DACL 正确） | `ARCH` + `UNKNOWN` |
| 3 | Executor 进程被攻陷 | 不能（无写/改 DACL/改 owner，且非 owner） | 不能 | 不能（无签名私钥） | 验签 + 版本比较 | 保持（前提：非管理员运行 + DACL 正确） | `ARCH` + `UNKNOWN` |
| 4 | 本机 Administrators 被攻陷 | 能（可取 owner、改 DACL） | 能（可写信任根） | 能（可用自有 key 重签并替换信任根） | 本地不能；需带外审计 | **失效** | `ARCH` |
| 5 | SYSTEM 被攻陷 | 能（TCB） | 能 | 能 | 本地不能 | **失效** | `ARCH` |
| 6 | 可恢复整机磁盘快照 | 能 | 能（快照含旧根+旧版本状态） | 不能（无签名私钥），但旧签名+旧版本仍"合法" | 本地不能；仅外部单调锚点（C/D）可 | 签名仍真，**新鲜性失效** | `ARCH` |
| 7 | 同时替换配置和本地版本状态 | 能（若两者同属攻击者可写域） | 能（同上） | 不能，但可重放旧签名 | 仅当 `min_config_version` 在**独立信任域**时可检测 | 前提破坏即失效 | `ARCH` |

**四种保证必须区分（`ARCH`）**：

1. **ACL 防篡改**：防场景 1-3；不防 4-7。等价于"形状/路径受控"，不是有效访问证明。
2. **签名认证**：证明"内容由持签名私钥者签发且未改"，**不证明新鲜**（挡不住旧签名重放）。
3. **外部单调状态**：`min_config_version` 放在 Executor 不可写、重启持久的信任域，可挡场景 3 与部分 7；若与配置同域（场景 4/5/6）则失效。
4. **硬件/远程防回滚**：场景 6/7 的唯一真正解；引入 C/D 的运维代价。

**管理员失陷后的安全边界**：代码层无法防 Administrators/SYSTEM；`"separate file + separate key" gives COMPONENT isolation ... It does NOT prove anti-rollback ... True B2 anti-rollback needs an independent trust domain ... that is a deployment requirement, not a property this file can assert.`（`SRC`，`journal.py:36-43`）。

### 3.3 A3：输出裁决

| 项目 | 结论 | 等级 |
|---|---|---|
| 推荐信任根方案 | **方案 A**：本机独立、PROTECTED DACL、Executor 只读的信任根文件；只作为研究系统最小可行，边界止于"Executor 进程级、管理员/SYSTEM 未失陷" | `READY_FOR_DESIGN_FREEZE`（方案层面） |
| 最小可信根字段 | `schema`, `deployment_id`, `min_config_version`, `key_id → {public_key_b64, state, not_before?, not_after?}`；`state ∈ ACTIVE/RETIRED/REVOKED/COMPROMISED`（R1 §3.3 已有框架） | `DESIGN_REQUIRED` |
| `min_config_version` 存放 | 与信任根**同一 DACL 边界**，Executor 只读、ADMIN 独占写；不得放在 Executor 可写的配置目录 | `DESIGN_REQUIRED` |
| 版本状态更新主体 | ADMIN 部署主体；单调只升不降，降级须 ADMIN 重新签发信任根并审计 | `DESIGN_REQUIRED` |
| 整机快照恢复后处理 | 方案 A **无法本地检测**；须带外核对并走 §6.3 恢复流程；若要自动检测则升级 C/D | `DESIGN_REQUIRED` / `UNKNOWN` |
| 明确保证 | 信任根未失陷时的来源真实性；Executor 进程被攻陷时不可回滚配置与版本 | `ARCH` |
| 明确不保证 | Administrators/SYSTEM 失陷、整机快照回滚、信任根私钥泄露后的来源真实性 | `ARCH` |

---

## 4. 双边配置更新状态机

定义对象：`deployment_id`、`config_version`、`manifest_digest`、`service_config_digest`、`executor_config_digest`、`key_id`、`activation_id`（均为 `DESIGN_REQUIRED` / `TODO`，基线不存在）。

### 4.1 状态定义（8 状态，含义不重叠）

| 状态 | 含义 | 等级 |
|---|---|---|
| `UNINITIALIZED` | 无有效配置或信任根未装载 | `DESIGN_REQUIRED` |
| `STAGED` | 新配置已预部署到两端 staging 位置，尚未验证 | `DESIGN_REQUIRED` |
| `VERIFIED` | 本端已验签/核对 digest/版本/key 状态，但尚未报告 READY | `DESIGN_REQUIRED` |
| `READY` | 两端各自 VERIFIED 且 digest 一致，已向激活主体报告 READY，等待激活 | `DESIGN_REQUIRED` |
| `ACTIVE` | 已提交 `activation_id`，两端切换到同一生效配置，接受新请求 | `DESIGN_REQUIRED` |
| `STALE` | 曾被 ACTIVE，已被更新版本正常超越；仅保留供历史验证，不接受新请求 | `DESIGN_REQUIRED` |
| `REVOKED` | 因撤销/失陷不再接受新请求（含密钥或 deployment 撤销） | `DESIGN_REQUIRED` |
| `RECOVERY_REQUIRED` | 不一致/验证失败/激活中断；须 ADMIN 干预，不自动猜测 | `DESIGN_REQUIRED` |

> `STALE` 与 `REVOKED` 不重叠：前者是版本被正常超越，后者是安全撤销。旧版本"保留或退役"通过 `STALE` 表达，不引入额外含义。

### 4.2 状态转换表

| 当前状态 | 进入条件 | 持久化位置 | 转换主体 | 必须验证字段 | 失败目标 | 重启后行为 |
|---|---|---|---|---|---|---|
| `UNINITIALIZED` | 首次安装前 / 信任根缺失 | 无或空状态标记 | ADMIN | 无（或信任根存在性） | 自身 | 重新检测信任根，仍缺失则保持 |
| `STAGED` | ADMIN 写入两份配置 + 清单到 staging | 两端 staging 文件 | ADMIN | 文件路径规范、文件存在 | `RECOVERY_REQUIRED` | 保留 staging，可重新 VERIFY |
| `VERIFIED` | 本端验签通过 | 验证结果（内存或带签名证据，`TODO`） | Service / Executor 各自 | 清单签名、`key_id` 状态、`deployment_id`、`config_version >= min_config_version`、`manifest_digest`、双侧 `service/executor_config_digest` | `RECOVERY_REQUIRED` | 验证结果不持久，须重新 VERIFY（`TODO`） |
| `READY` | 两端 VERIFIED 且 digest 一致 | READY 报告（须认证） | Service / Executor 各自 | 对端 digest 一致性、本端 READY 认证 | 不激活，退回 `VERIFIED` 或 `RECOVERY_REQUIRED` | READY 失效，重跑 VERIFY→READY |
| `ACTIVE` | `activation_id` 提交且两端 READY | `activation_id` + 生效配置引用 | 激活主体（ADMIN 或专责服务） | 两端 READY、`activation_id` 未被使用（防重放） | `RECOVERY_REQUIRED` | 读持久化 `activation_id`，重验配置符合该 id，否则 `RECOVERY_REQUIRED` |
| `STALE` | 出现更新 `activation_id` 并被 ACTIVE | 历史 activation 记录 | 激活主体 | 新 `activation_id` 单调更大 | 不回退 | 保持，仅供历史验证 |
| `REVOKED` | ADMIN 撤销 / 检测到失陷 | 信任根 state / 撤销标记 | ADMIN | 撤销决定须 ADMIN 授权 | 保持 | 保持 REVOKED |
| `RECOVERY_REQUIRED` | 任一验证失败 / 激活中断 / 单边不一致 | 状态标记 | ADMIN 干预 | 不适用 | 保持 | 保持，不自动切换到 ACTIVE |

`ARCH` + `DESIGN_REQUIRED`：整个状态机在基线中**不存在**（`TODO`）；Windows 下跨进程、跨文件系统的状态持久化原子性 `UNKNOWN`，须实测（§10）。

---

## 5. 配置激活和恢复协议

### 5.1 完整更新流程（8 步）

1. 可信部署主体 ADMIN 在可信环境生成新配置（Service + Executor）与新清单（`ARCH`；清单字段见 R1 §6.1）。
2. 用清单签名私钥对规范化清单签名，清单覆盖 §4 七个对象字段（`ARCH`；复用 `canonical.py:80-84` 原语，`SRC`）。
3. ADMIN 分别把两份配置与清单预部署到 Service 与 Executor 的 staging 位置（两端不共享目录，`ARCH`）。
4. 两端各自：按信任根 `key_id` 取公钥验签 → 核 `deployment_id` → `config_version >= min_config_version` → 计算/比对 `manifest_digest`、`service_config_digest`、`executor_config_digest`（`ARCH`/`TODO`）。
5. 两端各自验证成功后报告 READY；READY 报告须可认证（签名或经认证通道），防止伪造 READY（`DESIGN_REQUIRED`）。
6. 激活主体收到**两端** READY 后提交激活决定，写入新 `activation_id`（`DESIGN_REQUIRED`）。
7. 两端切换到同一 `activation_id`；旧 `activation_id` 转 `STALE`（`ARCH`）。
8. 旧版本配置保留至历史证据不再需要；删除前确认无 Journal Entry 依赖该版本密钥（`ARCH`；属未来 R-C 边界）。

### 5.2 关键问题回答

| 问题 | 结论 | 等级 |
|---|---|---|
| 谁拥有最终激活权 | 激活主体（ADMIN 或专责服务），**不是**任一端自行切换；两端只有 READY 权 | `DESIGN_REQUIRED` |
| 两端 READY 如何认证 | READY 报告须签名或经认证通道；激活主体核对来源与 digest，防伪造 READY | `DESIGN_REQUIRED` |
| 激活决定如何防重放 | `activation_id` 在 `deployment_id` 内单调；已被使用的 id 拒绝再次激活；清单签名覆盖该 id | `DESIGN_REQUIRED` |
| 不能原子切换时如何处理 | staged deployment + 显式激活；两端状态机记录，激活中断进入 `RECOVERY_REQUIRED`，不声称跨进程原子 | `ARCH` |
| 任一端未 READY 是否允许激活 | **不允许**；缺任一端 READY 即拒绝激活 | `DESIGN_REQUIRED` |
| 激活中途崩溃后恢复 | 按持久化 `activation_id` 与两端状态决定：两端均未 ACTIVE → 重跑激活；仅一端 ACTIVE → `RECOVERY_REQUIRED`，不自动对齐 | `DESIGN_REQUIRED` / `UNKNOWN`（持久化原子性） |
| 旧版本何时可删除 | 新版本 ACTIVE 且稳定、历史 Journal 验证不再依赖该版本密钥后 | `ARCH` |
| 跨进程跨文件系统不是普通原子重命名 | 成立；文件 rename 只覆盖单文件系统单对象，无法保证两端一致，须状态机 + 显式激活 | `ARCH` |

### 5.3 B3：不一致处理

| 情况 | 要求 | 等级 |
|---|---|---|
| Service 已预部署，Executor 未预部署 | 不得激活：缺 Executor READY | `DESIGN_REQUIRED` |
| Executor 已预部署，Service 未预部署 | 不得激活：缺 Service READY | `DESIGN_REQUIRED` |
| 一端验证失败 | 拒绝激活，进入 `RECOVERY_REQUIRED` | `DESIGN_REQUIRED` |
| 一端 READY 后配置被替换 | 激活前重新验证，或 READY 绑定不可变内容 digest；替换即 READY 失效 | `DESIGN_REQUIRED` |
| 激活决定丢失 | 按持久化状态恢复，不自行猜测；无持久化证据 → `RECOVERY_REQUIRED` | `DESIGN_REQUIRED` |
| Service 已激活，Executor 未激活 | 拒绝新请求或进入 `RECOVERY_REQUIRED` | `DESIGN_REQUIRED` |
| Executor 已激活，Service 未激活 | 拒绝新请求或进入 `RECOVERY_REQUIRED` | `DESIGN_REQUIRED` |
| 旧版本配置恢复 | 检查单调锚点：`config_version < min_config_version` 拒绝；旧签名重放按版本比较拒绝 | `DESIGN_REQUIRED` |

基线对照：`journal_service.py:306-334` 与 `journal_backed_executor.py:914, 1037` 已有 READ 路径验签与归属检查（`SRC`），但**没有**跨端版本/activation_id 一致性状态机（`TODO`）。

---

## 6. 密钥轮换、撤销与灾难恢复

### 6.1 四类密钥区分

| 密钥 | 作用 | 基线状态 | 等级 |
|---|---|---|---|
| 根信任密钥 | 信任锚，认证清单签名公钥 | 不存在（`TODO`） | `ARCH` |
| 部署清单签名密钥 | 签清单 | 不存在（`TODO`） | `ARCH` |
| Journal Entry 签名密钥 | 签 INTENT/RESULT 与 checkpoint | 单一 `signing_key`/`verify_key`，无 key_id/轮换（`SRC` `journal.py:230-244`） | `SRC` |
| Executor 相关身份密钥 | Receipt 验签等 | `executor_public_keys` 按 executor_id 组织（`SRC` `journal_service_config.py:154`），非清单密钥体系 | `SRC` |

**不得**把 `journal_service_config.py:198-215` 的 Allocation trusted_keys `key_id` 当作 Journal 或清单密钥标识（`SRC`）。

### 6.2 C1：密钥状态与允许操作

| 状态 | 签发新清单 | 验证新清单 | 验证历史清单 | 验证历史 Journal Entry | 接受新执行请求 | 等级 |
|---|---|---|---|---|---|---|
| `ACTIVE` | 允许 | 允许 | 允许 | 允许 | 允许 | `DESIGN_REQUIRED` |
| `ROTATING` | 限制（仅过渡清单） | 允许 | 允许 | 允许 | 允许（按过渡规则） | `DESIGN_REQUIRED` |
| `RETIRED` | 禁止 | 禁止 | 允许 | 允许 | 禁止 | `DESIGN_REQUIRED` |
| `REVOKED` | 禁止 | 禁止 | 禁止（新部署） | 允许（历史归档，见 §7） | 禁止 | `DESIGN_REQUIRED` |
| `COMPROMISED` | 禁止 | 禁止 | 禁止 | 需人工重估（§7.3） | 禁止 | `DESIGN_REQUIRED` |
| `UNKNOWN` | 禁止 | 禁止 | 禁止 | 禁止（fail closed） | 禁止 | `DESIGN_REQUIRED` |

基线中上述状态机**全部不存在**；当前只有单一 `verify_key`，无法表达 `RETIRED`/`REVOKED`（`SRC` `journal.py:230-244`、`journal_service.py:85-87`）。

### 6.3 C2：轮换流程

| 场景 | 流程 | 等级 |
|---|---|---|
| 正常签名密钥轮换 | 先向信任根加入新 ACTIVE key → 用新 key 签新清单 → 旧 key 转 RETIRED（仅历史） | `ARCH` |
| 根信任密钥轮换 | 新根由**旧根签名背书**（过渡期双根并存）→ 部署新根 → 旧根转 RETIRED → 撤销旧根 | `DESIGN_REQUIRED` |
| 计划内退役 | key 转 `RETIRED`，停止签发新清单，保留历史验证 | `ARCH` |
| 普通签名密钥泄露 | key 置 `COMPROMISED`/`REVOKED` → 新 key 重签全部在用清单 → 双端重新 VERIFY/激活 | `DESIGN_REQUIRED` |
| 根密钥泄露 | 不能用旧根背书新根；须**带外/线下重建信任**（ADMIN 物理核验 + 新根安装 + 全清单重签）；泄露窗口内历史证据需重估 | `DESIGN_REQUIRED` / `UNKNOWN` |
| 新密钥安装失败 | 旧 key 保持 ACTIVE 至新 key 验证通过；失败回滚安装，不中途切换 | `DESIGN_REQUIRED` |
| 旧 key 退役但历史需验证 | 公钥与状态归档，历史验证按当时 key 状态判定（§7） | `DESIGN_REQUIRED` |

关键回答：

- **新根如何被旧根认证**：旧根对新根签名背书，过渡期双根并存（`ARCH`）。
- **旧根失陷如何建立新根**：不能靠旧根背书，须线下/带外信任重建；当前仓库无此流程（`DESIGN_REQUIRED` / `UNKNOWN`）。
- **是否需要线下恢复**：根失陷场景需要（`ARCH`）。
- **撤销传播**：更新信任根 state + 清单版本推进；两端重新 VERIFY（`DESIGN_REQUIRED`）。
- **进程离线时避免继续接受已撤销密钥**：须本地撤销状态 + 启动强制刷新；超过有效期未刷新则 fail closed（`DESIGN_REQUIRED`）。基线无状态刷新机制（`TODO`）。
- **双根过渡期防降级选旧版本**：`min_config_version` 单调锚点 + 撤销列表，使旧 key 签的旧版本被版本比较拒绝（`DESIGN_REQUIRED`）。

### 6.4 C3：最小灾难恢复流程（`ARCH` / `DESIGN_REQUIRED`）

1. **停止新请求**：进入 `RECOVERY_REQUIRED`，拒绝新执行（`ARCH`）。
2. **验证恢复介质/离线根**：ADMIN 带外核验介质真实性（`DESIGN_REQUIRED`）。
3. **安装新信任根**：PROTECTED DACL，Executor 只读，ADMIN 独占写（`DESIGN_REQUIRED`）。
4. **重新签发部署清单**：新 `deployment_id` 或新 `config_version`，覆盖双边 digest（`DESIGN_REQUIRED`）。
5. **重新验证双边配置**：两端 VERIFY→READY（`DESIGN_REQUIRED`）。
6. **恢复激活**：提交新 `activation_id`，两端 ACTIVE（`DESIGN_REQUIRED`）。
7. **保留历史证据验证能力**：归档旧公钥与状态，历史条目仍可验（§7，`DESIGN_REQUIRED`）。

**现有代码尚未实现**：以上 7 步全部 `TODO`；基线只有单一验签公钥与 Journal 完整性校验（`SRC` `journal.py:221-244`、`journal_service.py:110-112`）。

---

## 7. 历史 Journal Entry 验证模型

### 7.1 D1：当前验证路径（源码位置 + 证据等级）

| 核对项 | 源码位置（基线 `305a7d6`） | 事实 | 等级 |
|---|---|---|---|
| Entry 签名验证主体 | `journal.py:520-570` `_verify_entry()` → `journal.py:139-143` `_verify()` → `canonical.py:80-84` `verify_signature()` | `AuthorityJournal` 自身在读取时逐条验签，调用 Ed25519 原语 | `SRC` |
| 全前缀完整性 | `journal.py:572+` `verify_integrity()`；`journal_service.py:110-112` `start()` | Service 启动时做全前缀校验，失败抛 `ServiceStartupError` | `SRC` |
| Service 验什么 | `journal_service.py:306-334` `_get_entries_from()` → `journal.py:497-517` `entries_from()` + `journal_service.py:346-355` `_require_entry_owner()` | Service 验每条签名/digest/seq 链，并逐条核 `entry.executor_id == caller executor_id`，异属整次 `READ_FORBIDDEN` | `SRC` |
| Executor 验什么 | `journal_backed_executor.py:914` `get_entries_from`；`journal_client.py:198-207` `_entry_result()`；`_require_local_identity()`（R1 §6.2 引用 `journal_backed_executor.py:711-723`） | Executor 经 RPC 取条目，`_entry_result()` 只检查形状；本地只比对 INTENT.executor_id，**不直接验签** | `SRC` |
| `JournalClient` 是否直接验签 | `journal_client.py:66-70, 181-196, 198-207` | **否**；只发 RPC 与形状检查，信任 Service 返回的已验证条目 | `SRC` |
| 公钥从何处注入 | `journal_service.py:85-87, 101-109` ← `journal_service_config.py:55` `journal_verify_key_b64` | Service 从配置读**单一**公钥构造 `AuthorityJournal`；无 key_id 查表 | `SRC` |
| 是否保存 key_id/部署版本/密钥历史 | `journal.py:108-124` `_ENTRY_FIELDS`；`journal.py:221-244` `__init__` | **否**；Entry 9 字段无 key_id/deployment_id/时间戳，Journal 无密钥表。`journal_service_config.py:198-215` 的 key_id 属 Allocation，非 Journal | `SRC` |
| 历史 INTENT/RESULT 验证上下文 | `journal.py:108-124` + `journal.py:497-570` | 有 seq/prev_digest/entry_digest/entry_signature/envelope/operation_id/executor_id；缺 key_id、deployment_id、签名时间 | `SRC` + `TODO` |

**结论**：当前历史验证上下文**不足以**独立回答"这条 Entry 由哪个 key、在哪个部署版本、何时签发"（`SRC` + `TODO`）。

### 7.2 D2：历史验证最小证据包

| 证据项 | 来源分类 | 当前状态 | 等级 |
|---|---|---|---|
| 原始 Journal Entry | 现有 Entry 提供 | 有（`entry_json`，`SRC` `journal.py:497-517`） | `SRC` |
| 原始签名 | 现有 Entry 提供 | 有（`entry_signature`，`SRC`） | `SRC` |
| 当时有效公钥或证书 | 外部归档 / 未来扩展 | 无；需按 key 历史归档 | `TODO` |
| `key_id` | 未来扩展 | Entry 无此字段 | `TODO` |
| 当时 `deployment_id` | 未来扩展 / 外部归档 | Entry 无此字段 | `TODO` |
| 当时 `manifest_digest` | 外部归档 | 无 | `TODO` |
| 当时密钥状态与撤销信息 | 外部归档 | 无 | `TODO` |
| 时间或序列证据 | 现有序列 + 未来扩展 | 有 seq（单调序列，`SRC`）；无时间戳 | `SRC` + `TODO` |

> 属未来扩展（R-C 边界，**本任务不推进**）的字段不得写入 R-A2；本轮只标明需求与边界（`DESIGN_REQUIRED`）。

### 7.3 D3：历史与当前权限分离

| 判断 | 规则 | 等级 |
|---|---|---|
| 历史 Entry 是否由当时可信密钥签发 | 按当时 key 状态判定；依赖归档公钥/状态，不按当前 key 状态追溯 | `ARCH` + `DESIGN_REQUIRED` |
| 当前 Executor 是否仍有资格执行新请求 | 按当前信任根/版本/双边一致性/SID 映射判定；与历史 Entry 合法性无关 | `ARCH` + `DESIGN_REQUIRED` |
| 历史 key 退役是否影响历史验证 | 不影响；`RETIRED` 仍可验历史（§6.2） | `ARCH` |
| 历史 key 泄露后是否重估泄露窗口内证据 | 需要；窗口内签名可能伪造，须人工/带外重估 | `ARCH` + `UNKNOWN` |
| key 撤销是否追溯否定所有历史 Entry | **否**；撤销面向新部署/新请求，历史合法性按当时状态判定 | `ARCH` |
| 不能仅凭当前 key 状态决定历史签名合法性 | 成立；否则会错误否定仍有效的历史证据 | `ARCH` |
| 不能仅凭历史签名合法推导当前授权有效 | 成立；历史合法性 ≠ 当前执行权 | `ARCH` |
| 源码现状 | 当前只做"本地 OS 身份 == 已签名 INTENT.executor_id"（`SRC` `journal_backed_executor.py:711-723`、`journal_service.py:346-355`），无部署版本维度判断（`TODO`） | `SRC` + `TODO` |

---

## 8. 综合威胁模型

| 攻击者能力 | 来源认证 | 回滚保护 | 配置一致性 | 历史证据 | 系统动作 | 等级 |
|---|---|---|---|---|---|---|
| 普通账户读写普通配置目录 | 保持（验签） | 保持（ACL+单调锚点） | 保持（双边 digest） | 不受影响 | 拒绝写；篡改即 fail closed | `ARCH` |
| 其他 Executor 访问自己配置目录 | 保持 | 保持 | 保持 | 不受影响 | 正确 DACL 下拒绝读写；形状检查仅形状 | `ARCH` + `UNKNOWN` |
| Executor 进程被攻陷 | 保持（无签名私钥） | 保持（信任根只读） | 一侧失配即拒绝 | 不影响历史合法性 | 新请求 fail closed | `ARCH` + `UNKNOWN` |
| 本机 Administrators 被攻陷 | **失效**（可换根重签） | **失效** | 可被单侧伪造 | 历史可重签污染 | 本地无法检测，依赖带外审计 | `ARCH` |
| SYSTEM 被攻陷 | **失效**（TCB） | **失效** | 可被伪造 | 同上 | 本地无法检测 | `ARCH` |
| 整机磁盘快照恢复 | 签名仍真，新鲜性失效 | **失效**（方案 A）；C/D 可抗 | 旧版本可能一致但陈旧 | 旧条目仍可验 | 本地不能检测；须外部单调锚点或带外核对 | `ARCH` + `UNKNOWN` |
| 同时替换配置与本地版本状态 | 信任根未替换则保持 | 锚点独立域可检测，同域失效 | 可被同时伪造 | 视是否触及归档 | 独立单调锚点检测，否则 `RECOVERY_REQUIRED` | `ARCH` |
| 根/签名密钥泄露 | 根失陷即失效 | 不影响版本但影响认证 | 可伪造清单 | 泄露窗口证据须重估 | 撤销 + 带外重建信任 + 重签 | `DESIGN_REQUIRED` / `UNKNOWN` |

---

## 9. 最终设计裁决

| # | 决策 | 结论 | 等级 |
|---|---|---|---|
| 1 | 最小可行信任根方案 | **方案 A**：本机独立、PROTECTED DACL、Executor 只读信任根文件；研究系统最小可行，边界止于 Executor 进程级、管理员/SYSTEM 未失陷 | `READY_FOR_DESIGN_FREEZE` |
| 2 | 抗回滚保证边界 | 当前方案只保证到 Executor 进程级；管理员/SYSTEM/整机快照失陷下不保证。若要抗快照须升级 C/D 另立阶段 | `DESIGN_REQUIRED` |
| 3 | 双边 staged deployment 协议 | 采用 §4/§5 状态机 + 显式激活；8 状态、7 对象字段、8 步流程、8 类不一致处理 | `READY_FOR_DESIGN_FREEZE`（规则层） |
| 4 | 激活与恢复规则 | 两端 READY 才可激活；`activation_id` 单调防重放；崩溃按持久化状态恢复；单边 ACTIVE 进入 `RECOVERY_REQUIRED` | `READY_FOR_DESIGN_FREEZE`（规则层）/ `UNKNOWN`（Windows 持久化原子性） |
| 5 | 密钥轮换及撤销协议 | 普通签名密钥轮换/撤销规则冻结（§6.2-6.3）；根密钥失陷须带外重建信任，流程未定 | 普通密钥 `READY_FOR_DESIGN_FREEZE` / 根失陷 `DESIGN_REQUIRED` + `UNKNOWN` |
| 6 | 历史证据归档与验证模型 | §7 证据包与分离规则冻结为需求；实现依赖 R-C 公钥注册表，本任务不推进 | `DESIGN_REQUIRED` |
| 7 | 对 R1 方案 B 的意见 | **保留**方案 B，附加条件：信任根最小字段冻结、状态机冻结、激活协议冻结、历史归档边界明确；不否决、不扩张 | `READY_FOR_DESIGN_FREEZE`（附条件） |

**未解除边界**：本阶段**不**自行冻结全部设计；**不**宣称 H1′/H2 `DESIGN_HOLD` 已解除；**不**进入 ACL 契约实现、清单生成、Executor 生产装配；**不**推进 R-B Store 归属、R-C Receipt V4/公钥注册表；**不**宣称系统已具备生产级 Windows 身份隔离或硬件级抗回滚（`ARCH`）。

---

## 10. 未决问题与后续阶段输入条件

### 10.1 未决问题（`UNKNOWN` / `DESIGN_REQUIRED`）

1. Windows 下信任根文件 + `min_config_version` 的持久化更新是否真正原子、是否可被 Executor 经继承 ACE 绕过（`UNKNOWN`）。
2. 两端 READY 报告的认证方式（签名 vs 认证通道）与激活主体形态（ADMIN 手工 vs 专责服务）尚未定（`DESIGN_REQUIRED`）。
3. 根信任密钥失陷的线下重建信任流程、撤销传播与离线刷新周期未定（`DESIGN_REQUIRED`）。
4. 历史证据归档的载体、保留期、公钥/状态归档格式未定，依赖 R-C（`DESIGN_REQUIRED`）。
5. 是否升级 C（TPM）或 D（远程服务）以抗整机快照回滚，取决于研究系统对"新鲜性"的要求等级（`DESIGN_REQUIRED`）。
6. `verify_integrity()` 全前缀校验在真实双账户、多进程并发下的行为与耗时未实测（`UNKNOWN`）。

### 10.2 Windows 双账户必测补充项（承接 R1 §9，本轮新增）

1. 方案 A 信任根文件：以 Executor 账户读成功、写/删/改 DACL/改 owner 全部失败；以其他 Executor 账户读写均失败。
2. `min_config_version` 更新：并发/中断下是否出现半写；进程重启后是否持久。
3. 两端 `activation_id` 单边提交、激活中途终止：重启后是否进入 `RECOVERY_REQUIRED` 且不误入 ACTIVE。
4. 旧签名清单重放 + 旧配置恢复：单调锚点是否确实拒绝。
5. 清单与信任根同时被管理员替换：验证本地无法检测（对照实验，记录残余保证）。

### 10.3 后续阶段输入条件

1. 本 R2 报告经独立审查通过；§9 七项裁决逐项获确认或修正。
2. 信任根最小字段、`min_config_version` 存放与写入主体正式冻结。
3. 双边状态机与激活协议（§4/§5）正式冻结，含 READY 认证与激活主体形态。
4. 根密钥失陷恢复流程（§6.3/§6.4）补充冻结，或明确降级为"研究系统不覆盖该场景"。
5. 历史证据归档方案与 R-C 边界确认；不得在 R-A2 内提前实现 R-C 字段。
6. 上述冻结后才按依赖顺序拆分：ACL 契约实现 → 清单生成验证 → Executor 生产装配 → Windows 双账户集成测试；**不得跳序**。
7. 边界保持：不改 R-A2 已冻结源码、不改 C2-C1-R1-R2、不提前进入 R-B/R-C、不宣称 H1′/H2 `DESIGN_HOLD` 解除、不宣称生产级 Windows 身份隔离或硬件级抗回滚。

---

## 边界声明

- 本轮**未修改**仓库任何文件；未建分支、未提交、未推送、未运行测试或部署脚本；`AUTO_MERGE.lock` 未触碰。
- 最终核验：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，HEAD `2f7dc34…`，worktree/index 与任务开始前一致。
- 报告写在仓库外：`D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R2.md`。
- 完成后**停止**，等待独立审查；不自行冻结全部设计，不进入实现阶段，不进入 R-B/R-C。
