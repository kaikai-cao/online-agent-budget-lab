# IAM-R-A2-EXECUTOR-CONFIG-TRUST-INDEPENDENT-REVIEW

**R1 / R2 配置信任设计独立审查**
**日期**：2026-12-05
**性质**：纯只读独立审查；不修改源码/测试/报告，不切分支，不提交推送，不运行测试，不预设审查通过。
**审查对象**：当前 HEAD 中已提交的三份报告（`git show HEAD:docs/research/...`）
**R-A2 历史源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（全部源码经 `git show 305a7d6:<path>` 读取）
**审查仓库**：`D:/Research/_publish/online-agent-budget-lab`

> 证据等级：`SRC` 固定源码事实（路径+符号+行号对应基线 `305a7d6`）；`TEST` 测试源码断言；`TEST-RUN` 实际运行测试；`ARCH` 设计推论；`UNKNOWN` 缺乏证据；`TODO` 尚未实现。
> **本轮未运行测试，报告不含 `TEST-RUN`。** 三份报告的已提交版本经 SHA256 复核与本地一致；R1/R2 提交 blob 哈希分别为 `58fec425…`/`74c6d4e8…`，初版为 `feec84c5…`。

---

## 最终裁决（前置摘要）

**`APPROVED_WITH_CONDITIONS`**

三份报告在核心安全语义上**未发现会导致规范不可实施的硬性矛盾**：身份域分离、配置生命周期、信任根层次、抗回滚边界、历史证据与当前授权分离、ACL 读写拆分均一致递进，且 B 部分 14 项源码事实全部核查通过。但存在 **6 项冻结前必须裁决/补充的条件**（C1–C6，见 §9），其中两项属于真实的设计表达缺陷（跨维度方案编号冲突、`min_config_version` 推进顺序未定义），其余为接口细化与实测保留。**在 C1–C6 被明确回答前，不得宣布 `APPROVED_FOR_DESIGN_FREEZE`。**

---

## 1. Git 基线与只读门禁

| 检查项 | 预期 | 实测 | 判定 |
|---|---|---|---|
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` | 同名 | PASS |
| HEAD | `7ae47b68c5d9314df163fab843a965503fee1ec5` | 同 SHA | PASS |
| parent | `2f7dc3494db1fb59e168157512e083029293138b` | 同 SHA | PASS |
| HEAD subject | — | `IAM-R-A2: add executor config trust design reports (design/R1/R2)` | PASS |
| 远端权威 SHA | 需实测 | `ls-remote` = `7ae47b6…`，与 HEAD 一致 | PASS |
| HEAD 与远端关系 | 一致 | 相等 | PASS |
| worktree / index | 干净 | `status --short --branch` 仅分支行；cached/unstaged diff 均空 | PASS |
| 三份报告存在 | 是 | 三文件均在 HEAD 树中，blob SHA 可读 | PASS |
| 三份报告属于 HEAD | 是 | `git show HEAD:<path>` 成功；SHA256 与本地一致 | PASS |
| 基线对象 | 可读 | `cat-file -t 305a7d6` = `commit` | PASS |
| `AUTO_MERGE.lock` | 保留 | 存在，0 字节，mtime `Dec 4 12:08` | **未触碰** |
| 审查报告 | 需新建 | 执行前不存在 | PASS |

**既有现象记录（非失败）**：remote-tracking ref `refs/remotes/origin/<branch>` 仍停留在 `2f7dc34`，`@{u}` 无法解析；根因是 `remote.origin.fetch` 仅有一条自定义 refspec（指向 `real-cli-gateway-e2e`），不覆盖本分支，而 push 不刷新 remote-tracking ref。按任务包约定**未执行** fetch / update-ref / 修改 refspec，仅据 `ls-remote` 判定远端权威状态。审查全程未切分支、未提交、未推送、未改仓库。

---

## 2. 三份报告内容摘要

| 报告 | 定位 | 核心结论 | 行数/字节 |
|---|---|---|---|
| 初版 `DESIGN` | M2 双账户下 Executor 配置归属、权限、信任关系的前置设计 | 推荐"独立 Executor 配置目录 + ADMIN 签名清单"；方案 A（Service 私有目录）结构性不兼容、方案 C 延期；给出 `from_config_file()` 读写拆分契约与 10 类威胁 | 416 行 / 38349 B |
| `R1` | 配置认证、版本新鲜度、ACL 有效权限、双边映射一致性补充审查 | 清单须有清单之外的预置信任根；仅加版本字段不防回滚，须 `min_config_version` 外部锚点；DACL 形状 ≠ 有效访问；历史 Journal 合法性与当前授权分离 | 306 行 / 28387 B |
| `R2` | 信任根抗回滚、双边更新协议、密钥生命周期、历史证据专项审查 | 信任根存储方案 A（本机 ACL 保护文件）；8 态双边状态机 + `activation_id`；普通签名密钥与根密钥失陷分流；历史证据包与分离规则 | 367 行 / 35182 B |

三份报告均明确标注：结论是设计判定，非已实现/已部署/已实测；H1′/H2 `DESIGN_HOLD` 未解除；不进入 R-B/R-C。

---

## 3. 跨报告一致性审查（A）

### 3.1 跨报告决策对照表

| 设计对象 | 初版报告 | R1 | R2 | 独立审查裁决 |
|---|---|---|---|---|
| Executor 配置目录 | 方案 B 独立目录 `RECOMMENDED`；方案 A Service 私有目录 `REJECT`；方案 C `DEFER` | 维持方案 B | 未重排；§9-7"保留方案 B" | **一致**；但与 R2 信任根"方案 A/B/C/D"编号跨维度冲突（C1） |
| 信任根 | ADMIN 签名密钥，形态未冻结 | 预置独立信任根，公钥按 `key_id` 取 | 信任根存储方案 A（本机 ACL 文件）推荐 | **一致递进**；"方案 A"仅指信任根维度，须显式标注（C1） |
| 部署清单 | ADMIN 签名，认证双边 digest/版本/SID | 清单字段集合（§6.1），时间窗可选 | 沿用，增加 `activation_id` 绑定 | **一致** |
| 版本锚点 | 单调 `config_version` + 清单撤销 | 信任根内 `min_config_version`，Executor 不可写 | `min_config_version` 与信任根同一 DACL 边界 | **一致**；但推进顺序未定义（C2） |
| 双边一致性 | 双端验签交叉核对，不一致 fail closed | 9 步验证顺序（§6.2） | 8 态状态机 + `activation_id` 防重放 | **一致递进** |
| ACL 契约 | `allowed_read/write_sids` 拆分 | 追加 owner/PROTECTED/父目录/重解析点 | 未重复，引用 R1 | **一致**；`dacl_problems` 规则 1 与新目录的张力须补（C3） |
| 历史 Journal 验证 | 属 R-C，不推进 | 历史合法性与当前授权分离 | 证据包 + 5 条分离规则 | **一致**，边界保持良好 |
| `service_sid` 语义 | 唯一信任锚点，不由 DACL 推断 | 保持独立锚点，不得塞进 `allowed_sids` | 保持 | **一致** |
| 主体语义 | ADMIN / Service / Executor / Administrators 分离 | 同 | 同 | **一致**，无混同 |
| 更新/撤销/恢复结论 | 两阶段发布，双端确认后废弃旧版 | 版本不一致一律 fail closed | 状态机 + `RECOVERY_REQUIRED` | **一致**，无相互矛盾 |

### 3.2 重点核对项

1. **R1 方案 B（配置目录）与 R2 方案 A（信任根）是否被正确区分**（任务包 A-1）：两者属于**正交维度**——前者是"Executor 配置文件放哪里"，后者是"验签公钥的可信根放哪里"。内容上未混淆；但两份报告各自使用"方案 A/B/C"编号，字面冲突。**裁决：语义不矛盾，表达需消歧（C1）。**
2. **四类信任对象是否分离**（A-2）：Executor 配置目录、部署清单、信任根、版本锚点在初版 §4-§7、R1 §3-§4、R2 §3-§4 中被明确定义为不同对象与不同 DACL 边界。**裁决：通过。**
3. **ADMIN 签名清单与根信任模型兼容**（A-3）：R1 的"清单之外预置信任根"与 R2 的"根信任密钥 / 清单签名密钥分离"是同一信任链的细化，无冲突。**裁决：通过。**
4. **`config_version` / `deployment_id` / `manifest_digest` / `key_id` / `activation_id` 语义统一**（A-6）：前四者在三份报告中语义一致；`activation_id` 为 R2 新增（双边切换点），与 `config_version` 不同义且未混用。**裁决：通过；但须在统一规范中固定五个字段的精确定义域。**
5. **方案编号是否引起误解**（A-8）：**是**——初版"方案 A=REJECT（Service 私有目录）"与 R2"方案 A=推荐（本机信任根）"字面直接冲突。**裁决：必须消歧（C1）。**

---

## 4. 固定源码证据核查（B）

所有行号对应基线 `305a7d6`。逐项记录"报告结论 / 源码事实 / 裁决"。

| # | 符号（基线路径与行号） | 报告结论 | 固定源码实际事实 | 裁决 |
|---|---|---|---|---|
| B-1 | `journal_identity.py:298-321` `IdentityAuthorizer.authorize` | OS SID 为唯一主键，claim 只核对不信任（初版 SRC-4） | 实测：`executor_id_for_sid(caller.sid)` 解析，`claimed_executor_id != executor_id` 抛错；注释 "SID is the sole primary key. No account-name fallback" | **吻合** `SRC` |
| B-2 | `journal_identity.py:322-333` `authorize_read` | 读路径同样按 SID 绑定（初版 SRC-4） | 实测：直接 `return self._config.executor_id_for_sid(caller.sid)` | **吻合** `SRC` |
| B-3 | `journal_identity.py:448-500` `ExecutorIdentityBinding.__init__` | SID→单值、不可变映射（初版 SRC-7） | 实测：`self._map = MappingProxyType(resolved)`；重复 SID 抛错 | **吻合** `SRC` |
| B-4 | `journal_identity.py:558-696` `from_config_file` | 生产边界装载器，`allowed_sids` 必须恰为 `(service_sid,)`；只传 `allowed_sids`+`forbidden_write_sids`，未传 `forbidden_read_sids`（初版 SRC-7/8） | 实测：第 669 行 `if tuple(allowed_sids) != (service_sid:)` 抛错；`verify_private_file` 调用（约 688-692 行）确未传 `forbidden_read_sids`/`principal_allowlist`；无账户名→SID 转换 | **吻合** `SRC` |
| B-5 | `journal_identity.py:701-733` `resolve` | 强制真实 provider 类型 + Win32 token 来源标签（初版 SRC-7） | 实测：`type(self._provider) is not _PRODUCTION_PROVIDER_TYPE` 与 `identity.via != _PRODUCTION_IDENTITY_VIA` 均抛错；再 `_map.get(sid)` | **吻合** `SRC` |
| B-6 | `journal_backed_executor.py:711-727` `_require_local_identity` | 本地 OS 身份必须等于已签名 INTENT 的 executor_id（初版 SRC-6） | 实测：`resolve()` 得 `local_executor_id`，与 `signed_executor_id` 比对，不符抛 `IDENTITY_INTENT_MISMATCH`；注释明确仅接受已验签条目 | **吻合** `SRC` |
| B-7 | `journal_backed_executor.py:729-738` `_intent_executor_id` | 从已签名 INTENT 取权威 executor_id | 实测：`client.get_entry(...phase="INTENT")` 后调 `_require_local_identity` | **吻合** `SRC` |
| B-8 | `journal_backed_executor.py:664-690` `__init__` | 强制 `identity_binding`；`require_production_identity` 默认 False；`PRODUCTION_WIRING_ABSENT` | 实测：非 `ExecutorIdentityBinding` 抛 `LOCAL_IDENTITY_BINDING_REQUIRED`；第 680 行注释 "PRODUCTION_WIRING_ABSENT -- no such entry point exists in this repo" | **吻合** `SRC` |
| B-9 | `journal_service.py:346-355` `_require_entry_owner`；`:306-334` `_get_entries_from` | Service 逐条核 Entry 归属，异属整次 fail closed（R1 §6.2） | 实测：`owner = entry.get("executor_id"); if owner != executor_id: raise ServiceError("READ_FORBIDDEN")` | **吻合** `SRC` |
| B-10 | `journal.py:139-143, 520-570` `_verify_entry`；`:221-244` `__init__` | 单一 `verify_key`，逐条验签，无 key_id（R1/R2） | 实测：`_verify(self._verify_key, entry["entry_signature"], ...)`；`__init__(signing_key, verify_key)` 仅两把密钥 | **吻合** `SRC` |
| B-11 | `journal_client.py:66-70, 181-207` | `JournalClient` 自身不验签（R1 §6.2） | 实测：`verify_integrity`/`get_entries_from` 仅 `_call` RPC；`_entry_result` 只查 `phase`/`idempotent` 形状 | **吻合** `SRC` |
| B-12 | `journal_service_config.py:113-141, 244-265` | SID→唯一 executor_id 强制 len==1；公钥必须存在（初版 SRC-5） | 实测：`len(exec_ids)!=1` 抛错；`executor_id_for_sid` 中 `len(allowed)!=1` 抛错并调 `public_key_for` | **吻合** `SRC` |
| B-13 | `scripts/create_journal_service_config.py:42, 87` | `--os-identity` 帮助文本为 `DOMAIN\user`（账户名），映射主键为账户名（初版 SRC-14） | 实测：`help="OS account (DOMAIN\\user) allowed to use executor-id"`；`{args.os_identity: [args.executor_id]}`；全树无 `LookupAccountName` | **吻合** `SRC` |
| B-14 | `scripts/setup_journal_service_acl.ps1:53-61` | `/inheritance:r` + Service FullControl + 显式 DENY Executor `(RX,D,W)`（初版 SRC-13） | 实测第 55 行 `/deny "*$DenySid:(OI)(CI)(RX,D,W)"`；第 60/61 行锁定 ConfigDir/StateDir | **吻合** `SRC` |
| B-15 | `journal_fileacl.py:149-252` `read_dacl` | 只解析单对象 DACL 形状；丢弃 owner；不查 PROTECTED；NULL DACL 表示为 Everyone:GENERIC_ALL（初版 SRC-10） | 实测：`DaclView` 仅 `allow/deny/unparsed` 无 owner；NULL DACL 返回 `{"S-1-1-0": GENERIC_ALL}`；未读 `PROTECTED_DACL` 标志 | **吻合** `SRC` |
| B-16 | `journal_fileacl.py:274-369, 371-395` `dacl_problems` / `verify_private_file` | 默认 allowlist = allowed_sids+SYSTEM+Admins；DENY 仅接受 expected 且覆盖读写；expected_deny 由 forbidden 并集构造（初版 SRC-9/11） | 实测逐条规则吻合；`verify_private_file` 从 `forbidden_read_sids + forbidden_write_sids` 去重构造 `expected_deny` | **吻合** `SRC` |

### 4.1 任务包特别质询逐项回答

1. **`verify_private_file()` 是否仅检查单个对象 DACL 形状？** 是。`read_dacl()` 只读 `GetNamedSecurityInfoW(SE_FILE_OBJECT, DACL_SECURITY_INFORMATION)`，未做有效访问计算（`SRC` B-15/B-16）。报告表述准确。
2. **是否检查 Owner / 父目录 / 重解析点？** 均不检查。`DaclView` 无 owner；无父目录链校验；`from_config_file()` 直接 `Path(path).read_text()`，无 `realpath` 比对（`SRC`）。报告将其列为 `DESIGN_REQUIRED`，准确。
3. **`from_config_file()` 是否有真实生产调用点？** 无。全树 grep 仅见定义（`journal_identity.py:558`）与内部 `for_production`（`:695`），无外部生产入口（`SRC`）。报告 `PRODUCTION_WIRING_ABSENT` 成立。
4. **`JournalBackedExecutor` 是否有真实生产实例化点？** 无。`require_production_identity=True` 仅在错误消息字面出现（`:684`），无实际以 True 实例化的生产点（`SRC`）。成立。
5. **Service 生成器账户名与运行时 SID 映射是否闭合？** **不闭合**。生成器主键为 `DOMAIN\user`，运行时 `executor_id_for_sid` 按 SID 查，无转换实现（`SRC` B-12/B-13）。报告正确识别为生产装配断点。
6. **`AuthorityJournal` 是否只有单一 `verify_key`？** 是（`SRC` B-10）。成立。
7. **Journal Entry 是否存在 `key_id`/`deployment_id`/`config_version` 字段？** 否。`_ENTRY_FIELDS` 为固定 9 字段，`__init__` 无版本字段；`git grep` 在 `journal.py`/`journal_identity.py` 无命中（`SRC`）。成立。
8. **`JournalClient` 是否自身执行签名验证？** 否（`SRC` B-11）。成立。
9. **当前代码是否具备信任根/签名清单/抗回滚机制？** 均不具备（`TODO`）；`journal.py:36-43` 源码注释亦明确抗回滚是部署要求而非本文件属性（`SRC`）。成立。

**B 部分总裁决：14 项源码事实 + 9 项特别质询全部与报告吻合，未发现把测试断言写成 TEST-RUN、或把架构建议写成已实现能力的表述。**

---

## 5. 信任根与抗回滚审查（C）

### 5.1 攻击者能力矩阵

| 攻击者能力 | 配置篡改 | 清单伪造 | 信任根替换 | 版本回滚 | 可检测性 | 系统动作 | 等级 |
|---|---|---|---|---|---|---|---|
| 普通账户可读写普通配置目录 | 不能（ACL 正确） | 不能 | 不能 | 不能 | 验签/digest 失败 | fail closed | `ARCH` |
| 其他 Executor 访问自己配置目录 | 不能读则不能写 | 不能 | 不能 | 不能 | DACL 形状检查（**仅形状**） | fail closed | `ARCH`+`UNKNOWN` |
| Executor 进程被攻陷 | 不能（无写/改 DACL/owner） | 不能（无签名私钥） | 不能 | 不能（信任根只读） | 验签 + 版本比较 | 新请求 fail closed | `ARCH`+`UNKNOWN` |
| 本机 Administrators 被攻陷 | 能（取 owner/改 DACL） | 能（自有 key 重签） | 能 | 能 | 本地不能，须带外审计 | 本地无法保证 | `ARCH` |
| SYSTEM 被攻陷 | 能（TCB） | 能 | 能 | 能 | 本地不能 | 本地无法保证 | `ARCH` |
| 整机磁盘快照恢复 | 能 | 不能（无私钥），旧签名重放 | 能（快照含旧根） | 能 | 本地不能；仅外部单调锚点可 | 新鲜性失效，须带外核对 | `ARCH`+`UNKNOWN` |
| 同时替换配置+本地版本状态 | 能 | 视私钥 | 视域隔离 | 能（同域时） | 仅当锚点独立域可检测 | `RECOVERY_REQUIRED` | `ARCH` |

### 5.2 审查裁决

- **本机 ACL 能提供什么**（C-1/C-2）：组件隔离、就地篡改检测、把普通账户/其他 Executor/被攻陷 Executor 进程挡在写权限之外；配合清单签名提供来源认证。**R2 表述准确，未夸大。**
- **不能提供什么**： Administrators/SYSTEM 失陷、整机快照回滚、信任根私钥泄露后的来源真实性与新鲜性。**R2 §3.2/§9 已明确列出，边界诚实。**
- **是否把 ACL 误称为硬件级抗回滚**：**否**。R2 §3.2 明确"ACL 防篡改 / 签名认证 / 外部单调状态 / 硬件或远程防回滚"四种保证分离，且引用 `journal.py:36-43` 源码自证单机不抗快照回滚。**裁决：通过。**
- **是否需要 TPM/远程单调状态**：仅当需要抗整机快照/管理员失陷时需要；对本研究系统，R2 选方案 A 作为最小可行、把 C/D 列为未来 `DESIGN_REQUIRED`，合理。**裁决：通过。**
- **最小保证边界**：信任根未失陷时的来源真实性 + Executor 进程级不可回滚。合理且与系统规模相称。**裁决：通过。**

---

## 6. 双边配置更新协议审查（D）

### 6.1 八状态定义核查

| 状态 | 定义明确 | 持久化位置 | 转换主体 | 前置条件 | 重启行为 | 裁决 |
|---|---|---|---|---|---|---|
| `UNINITIALIZED` | 是 | 无/空标记 | ADMIN | 信任根缺失 | 重新检测 | 通过 |
| `STAGED` | 是 | 两端 staging 文件 | ADMIN | 路径规范/存在 | 保留 staging 重跑 VERIFY | 通过 |
| `VERIFIED` | 是 | 结果内存或带签名证据（`TODO`） | 各端 | 验签/digest/版本/key 状态 | 不持久，须重验 | 通过 |
| `READY` | 是 | 认证后的 READY 报告 | 各端 | 两端 VERIFIED 且 digest 一致 | READY 失效，重跑 | 通过 |
| `ACTIVE` | 是 | `activation_id`+生效配置引用 | 激活主体 | 两端 READY、`activation_id` 未用 | 重验，否则 `RECOVERY_REQUIRED` | 通过 |
| `STALE` | 是 | 历史 activation 记录 | 激活主体 | 更新 activation 单调更大 | 保持，仅供历史验证 | 通过（但见 C4） |
| `REVOKED` | 是 | 信任根 state/撤销标记 | ADMIN | ADMIN 授权 | 保持 | 通过 |
| `RECOVERY_REQUIRED` | 是 | 状态标记 | ADMIN 干预 | 任一失败/中断 | 保持，不自动切 ACTIVE | 通过 |

八状态互不重叠（`STALE`=版本被正常超越，`REVOKED`=安全撤销），符合任务包要求。

### 6.2 关键质询逐项回答

1. **两端 READY 后配置是否仍可能被替换？** 可能。R2 §5.3 给出"激活前重新验证或 READY 绑定不可变内容 digest"。**裁决：通过，但须在统一规范中强制"激活前重新验签"（见 C5）。**
2. **激活决定是否绑定两个配置摘要？** R2 §5.1-6/§5.2 要求 `activation_id` 由激活主体提交、清单签名覆盖相关字段，隐含绑定双边 digest。**裁决：基本通过；建议显式要求 `activation_id` 的激活记录包含 `service_config_digest` 与 `executor_config_digest`（C5）。**
3. **`activation_id` 如何防重放？** 在 `deployment_id` 内单调 + 已用 id 拒绝复用 + 清单签名覆盖。**裁决：通过。**
4/5. **单边 ACTIVE 的处理**：R2 §5.3 明确 Service 已激活 Executor 未激活、或反之，均"拒绝新请求或进入 `RECOVERY_REQUIRED`"。**裁决：通过。**
6. **激活中途崩溃是否可能放行旧版本？** 不会自动放行：重启后按持久化 `activation_id` 重验，不一致进 `RECOVERY_REQUIRED`。**但存在 C2 风险（见下）。**
7. **`min_config_version` 过早推进是否造成无法恢复？** **是**——这是本次审查发现的关键缺口。若 `min_config_version` 在双端 ACTIVE 前被推进到 v2，而此时一端仍为 v1 或 v2 配置损坏，则回滚到 v1 会被单调锚点拒绝，系统卡死。**R2 未明文规定推进顺序。裁决：必须补充"min_config_version 仅在双端 ACTIVE 后推进"（C2）。**
8. **`min_config_version` 过晚推进是否允许回滚？** 是——若在双端 ACTIVE 后长期不推进，旧版本 v1 仍满足 `>= min_config_version`，可被重放。**裁决：必须补充推进的触发点与上限延迟（C2）。**

### 6.3 三个故障时序

**时序 A：正常升级（闭合，需补推进点）**
T0 ACTIVE@v1, min=1 → T1 ADMIN 生成 v2 清单+双配置至 STAGED → T2 两端 VERIFIED（验签、digest、v2≥min）→ T3 两端 READY（认证）→ T4 激活主体提交 A2，两端 ACTIVE@v2 → T5 **ADMIN 推进 min=2（R2 未明文，须在 T4 后）** → T6 v1→STALE。结论：在补入 T5 顺序后闭合。

**时序 B：单边激活后崩溃**
T0 ACTIVE@v1 → T1–T3 v2 STAGED/VERIFIED/READY → T4 Service 切 A2（ACTIVE@v2）→ T4.5 Executor 进程崩溃，仍 ACTIVE@v1 → T5 重启后 Executor 读 A1、Service 读 A2，检测不一致 → `RECOVERY_REQUIRED`，拒绝新请求 → T6 ADMIN 决定重跑到 A2 或回滚 A1。**风险**：若 T4.5 前 min 已推进到 2，则回滚 A1 被单调锚点拒绝，恢复空间被压缩为零。结论：状态机正确，但 C2 必须闭合。

**时序 C：双边升级中途回滚**
T0 ACTIVE@v1 → T1 v2 STAGED 到两端 → T2 Executor VERIFIED、Service VERIFY 失败（digest 不符）→ `RECOVERY_REQUIRED` → T3 ADMIN 撤销 v2 staging，两端回 v1（v1 未被触碰可直接恢复）→ T4 若攻击者在此期间把 Executor 的 v1 换为旧快照 v0，则 v0 < min=1 被单调锚点拒绝。结论：R2 §5.3"一端验证失败拒绝激活"+"旧版本恢复检查单调锚点"正确；建议明文"STAGED 与 ACTIVE 配置物理分离"（C5）。

---

## 7. 密钥生命周期与历史证据审查（E）

### 7.1 E1 密钥生命周期

| 审查点 | 三份报告结论 | 审查裁决 |
|---|---|---|
| 四类密钥区分（根/清单/Entry/Executor） | R2 §6.1 明确区分，且指出 `journal_service_config.py:198-215` 的 `key_id` 属 Allocation trusted_keys、非 Journal 密钥（`SRC`） | **通过**，这是易错点，报告处理正确 |
| 普通轮换 vs 根密钥失陷分流 | R2 §6.3：普通轮换=加新 key→签新清单→旧 key RETIRED；根失陷=线下带外重建信任 | **通过**，未混淆 |
| 新根如何被旧根认证 | 旧根签名背书，过渡期双根并存 | **通过**（`ARCH`） |
| 旧根失陷带外恢复 | 不靠旧根背书，须 ADMIN 物理核验 + 新根安装 + 全清单重签 | **通过**，标 `DESIGN_REQUIRED`/`UNKNOWN` |
| 撤销传播到离线 Executor | 本地撤销状态 + 启动强制刷新 + 超期 fail closed | **通过**为设计需求；当前 `TODO`（`SRC` 单一 verify_key 无状态） |
| 过渡期是否允许降级 | `min_config_version` + 撤销列表使旧 key 签的旧版本被拒 | **通过**，但与 C2 联动 |
| 历史密钥验证历史记录 | §6.2 `RETIRED` 可验历史、`REVOKED` 不接受新请求 | **通过** |
| 泄露密钥的历史可信窗口 | R2 §7.3 要求重估泄露窗口，标 `UNKNOWN` | **通过**，未夸大 |

### 7.2 E2 历史 Journal Entry

直接核查基线：Entry 签名 `journal.py:520-570`、单一 `verify_key` `:221-244`、Service/Client 验签边界 `journal_service.py:306-355`/`journal_client.py:181-207`、无 `key_id`/部署版本持久化、无历史密钥归档——与 R2 §7.1 表述**完全一致**（`SRC`，详见 §4 B-9/B-10/B-11 及 4.1-7）。

五项分离规则裁决：

1. **历史 Entry 当时是否由可信密钥签发** — 按当时 key 状态判定，依赖归档（`DESIGN_REQUIRED`）。通过。
2. **当前 Executor 是否允许执行新请求** — 按当前信任根/版本/双边一致/SID 映射判定（`SRC`：`_require_local_identity`）。通过。
3. **历史密钥退役** — 不影响历史验证（`RETIRED` 可验）。通过。
4. **历史密钥泄露** — 窗口内证据须重估（`UNKNOWN`）。通过。
5. **长期可验证性** — 需归档公钥/状态/序列，属未来 R-C。通过，边界保持。

**未发现"把当前密钥有效等同于历史签名合法"或"把历史签名合法等同于当前授权有效"的错误表述。** 三份报告在此维度一致且诚实。

---

## 8. ACL 契约可实现性（F）

### 8.1 必答问题

| # | 问题 | 审查结论 | 等级 |
|---|---|---|---|
| 1 | 现有 `allowed_sids` 是否应废弃或拆分 | 应拆分。单参数混同信任锚点/allow 白名单/读权限三种语义，且无法区分 Read/Write（`SRC` B-4/B-16）。报告正确 | `DESIGN_REQUIRED` |
| 2 | Service 是否必须读取 Executor 配置 | 否，可选校验；初版 §6.1 与 R1 §5 一致标 `CONDITIONAL` | `ARCH` |
| 3 | Executor 是否允许读但不能改 | 是。Read ACE + 目录 traverse；无 Write/DELETE/WRITE_DAC；无 DENY ACE。报告正确（`ARCH`+`UNKNOWN`） | `DESIGN_REQUIRED` |
| 4 | 部署主体如何获得更新权限 | 经 `allowed_write_sids` 含 ADMIN；写权限仅安装期。报告正确 | `DESIGN_REQUIRED` |
| 5 | Administrators/SYSTEM 如何进入威胁模型 | 作为平台 TCB，代码不能防，保留 FullControl 但不得充当 `service_sid`（`SRC` B-1/B-16）。报告正确 | `ARCH` |
| 6 | ACL 形状检查与 Windows 实际访问测试如何分别验收 | 形状检查用注入 `DaclView` 单测（`TEST`，非 `TEST-RUN`）；有效访问用真实双账户实测（`UNKNOWN`）。报告明确区分 | `UNKNOWN` |

### 8.2 可实现性发现（C3）

当前 `dacl_problems()` 规则 1（`journal_fileacl.py:274-369`）要求"**`allowed_sids` 中至少一个 SID 持有非零 allow ACE**"，规则 2 要求所有 allow 主体在 `principal_allowlist`（默认 `allowed_sids + SYSTEM + Admins`）。方案 B 的 Executor 配置目录目标是"Executor SID 有 Read ACE、Service SID 非必需（可选）"。若拆分后把 `allowed_read_sids=(executor_sid,)` 直接替入规则 1 的 `allowed_sids` 位置，规则 1 语义将变为"Executor SID 必须有 allow ACE"——这**恰好符合方案 B**；但若实现者保留 `service_sid` 作为规则 1 检查对象而 Executor 目录未给 Service SID allow ACE，则会 fail closed。

**裁决**：报告已正确指出"必须拆分参数"并构造 `principal_allowlist`，但**未明文规定 `dacl_problems()` 规则 1（锚点 allow ACE 存在性）在拆分后应以哪个集合为检查对象**。这是接口契约的可实现性缺口，须在实现任务包中明确（C3）。**这不是矛盾，是待细化项。**

### 8.3 未来实现接口契约（不改代码）

```
from_config_file(
    path, *,
    service_sid,                     # 信任锚点，必填，完整 SID，非 TCB/broad
    allowed_read_sids,               # 含 Executor SID；可选含 Service SID
    allowed_write_sids,              # 仅含 ADMIN 部署主体；不含 Executor/Service/broad
    forbidden_read_sids=(),          # 其他 Executor + broad；当前未传，须补
    forbidden_write_sids=(),         # Executor 自身 + 其他 Executor + Service + broad
    expected_deny_sids=(),           # 由 forbidden_* 并集构造；排除需读主体
    manifest,                        # ADMIN 签名清单（来源认证）
) -> ExecutorIdentityBinding
```
配套：`dacl_problems()` 规则 1/2/4 须同步改造并明确检查对象；新增 owner ∈ {ADMIN, Administrators, SYSTEM}、文件与目录均 PROTECTED、父目录链与重解析点拒绝（当前 `SRC` 均缺失）。

---

## 9. 统一设计规范裁决（G）

### 9.1 最终决策表

| 决策对象 | 当前设计 | 审查结果 | 必要修订 | 状态 |
|---|---|---|---|---|
| Executor 配置目录 | 方案 B 独立目录 + ADMIN 签名清单 | 一致、可实施；编号与 R2 冲突 | 消歧方案编号（C1） | `APPROVED_WITH_CONDITIONS` |
| 部署清单 | ADMIN 签名，认证双边 digest/版本/SID | 一致 | 固定五字段精确定义域 | `READY_FOR_DESIGN_FREEZE` |
| 信任根 | R2 方案 A 本机 ACL 保护文件 | 一致递进，边界诚实 | 消歧"方案 A"维度（C1） | `APPROVED_WITH_CONDITIONS` |
| 版本锚点 | 信任根内 `min_config_version` | 一致，但推进顺序缺失 | 定义推进点与上限延迟（C2） | `APPROVED_WITH_CONDITIONS` |
| 双边激活协议 | 8 态状态机 + `activation_id` | 状态清晰、能处理崩溃与单边 | 激活前重验 + 激活记录绑定双 digest（C5） | `APPROVED_WITH_CONDITIONS` |
| 密钥生命周期 | 四类密钥、6 状态、分流轮换 | 一致，未混淆根失陷 | 无（历史归档属 R-C） | `READY_FOR_DESIGN_FREEZE` |
| 历史 Journal 验证 | 证据包 + 5 条分离规则 | 一致，边界保持良好 | 归档机制属未来 R-C | `READY_FOR_DESIGN_FREEZE` |
| ACL 校验契约 | `allowed_read/write_sids` 拆分 | 一致，可实现性基本成立 | 明确 `dacl_problems` 规则 1 检查对象（C3） | `APPROVED_WITH_CONDITIONS` |
| Executor 生产装配 | 未做，`PRODUCTION_WIRING_ABSENT`（`SRC`） | 保持未做，正确 | 生成器改 SID 主键；明确 `require_production_identity=True` 注入点 | `READY_FOR_DESIGN_FREEZE`（作为后续阶段输入） |

### 9.2 冻结前必须满足的条件（C1–C6）

| 编号 | 条件 | 性质 | 等级 |
|---|---|---|---|
| C1 | **方案编号消歧**：初版"方案 A/B/C"=配置目录维度；R2"方案 A/B/C/D"=信任根存储维度。统一规范中须重命名为 `CONFIG_DIR_*` 与 `TRUST_ROOT_*`，杜绝"方案 A 被 REJECT"与"推荐方案 A"的字面冲突 | 真实表达缺陷 | `DESIGN_REQUIRED` |
| C2 | **`min_config_version` 推进顺序**：仅在两端 ACTIVE 后推进；定义触发点、上限延迟与"推进前崩溃"的恢复规则，避免过早推进卡死恢复、过晚推进允许回滚 | 真实设计缺口 | `DESIGN_REQUIRED` |
| C3 | **`dacl_problems` 规则 1 检查对象**：拆分后明确锚点 allow ACE 存在性以哪个集合为准；同步改造规则 1/2/4 | 接口细化 | `DESIGN_REQUIRED` |
| C4 | **`STALE` 与历史密钥归档区分**：`STALE` 指旧配置，历史验证还需旧公钥/状态归档，二者不得混为一谈 | 概念澄清 | `DESIGN_REQUIRED` |
| C5 | **激活记录绑定双 digest + 激活前重验**：`activation_id` 记录须包含 `service_config_digest`、`executor_config_digest`；激活前重新验签防 READY 后被替换；STAGED 与 ACTIVE 配置物理分离 | 实现规范 | `DESIGN_REQUIRED` |
| C6 | **Windows 双账户实测**：ACL 有效访问、父目录/重解析点、跨进程状态持久化原子性、真实 pipe 双身份。当前全部 `UNKNOWN`，mock（`TEST`）不可替代 | 实测保留 | `UNKNOWN` |

### 9.3 分档结论

- **可冻结**：部署清单字段、密钥生命周期、历史 Journal 验证模型、Executor 生产装配作为后续阶段输入——这四项语义清晰、无矛盾、边界诚实。
- **需补充后冻结**：Executor 配置目录、信任根、版本锚点、双边激活协议、ACL 校验契约——须先满足 C1–C5。
- **必须等待 Windows 实测**：所有有效访问权限、跨进程持久化原子性、真实双账户行为（C6）。
- **属未来 R-B/R-C，不得混入本阶段**：Store 归属（`executions` 无 executor_id 列，`SRC`）、Receipt V4 与公钥注册表、历史密钥归档载体、H1′/H2 `DESIGN_HOLD` 解除。
- **是否批准形成统一设计规范**：**批准形成，但以 C1–C6 为冻结前置条件**；在 C1–C5 被书面回答、C6 进入验收计划前，不宣布 `APPROVED_FOR_DESIGN_FREEZE`。

---

## 10. 必要修订与后续阶段输入条件

1. **本次审查不修改任何报告**；C1–C6 由后续修订任务包处理，届时生成修订版而非替换已提交三份报告。
2. **统一规范的输入**：三份已提交报告 + 本审查 C1–C6；冻结产物应为一份独立"配置信任规范冻结版"，保留原三份报告作历史。
3. **实现阶段依赖顺序**（不得跳序）：① ACL 契约实现（含 C3 规则改造）→ ② 配置清单生成与验证（含 C2 推进逻辑）→ ③ Executor 生产装配（`require_production_identity=True`、`from_config_file()` 真实调用点、生成器改 SID 主键）→ ④ Windows 双账户集成测试（C6）。
4. **边界保持**：不改 R-A2 已冻结源码、不改 C2-C1-R1-R2、不解除 H1′/H2 `DESIGN_HOLD`、不进入 R-B/R-C、不宣称生产级安全或跨存储原子性。
5. **完成标准复核**：三份报告均从 HEAD 读取（`git show HEAD:`）✅；R-A2 源码全部基于 `305a7d6` ✅；跨报告冲突有裁决（C1–C6）✅；三个故障时序已分析 ✅；信任根/抗回滚边界明确 ✅；历史证据与当前实现边界明确 ✅；ACL 契约可实现性已分析 ✅；未知事项如实保留 ✅；仓库 HEAD/worktree/index 不变（见边界声明）✅；报告仅写仓库外 ✅。

---

## 边界声明

- 本轮**未修改**仓库任何文件；未切分支、未提交、未推送、未运行测试或部署脚本；未执行 fetch / update-ref / 修改 refspec；`AUTO_MERGE.lock` 未触碰。
- 最终核验：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，HEAD `7ae47b6…`，worktree/index 与任务开始时一致。
- 报告写在仓库外：`D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-INDEPENDENT-REVIEW.md`。
- 裁决为 **`APPROVED_WITH_CONDITIONS`**：核心一致、无硬性矛盾，但 C1–C6 满足前不得宣布设计冻结通过。完成后**停止**，等待独立审查，不进入任何实现阶段。
