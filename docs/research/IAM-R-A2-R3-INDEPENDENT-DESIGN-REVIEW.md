# IAM-R-A2-R3-INDEPENDENT-DESIGN-REVIEW

**R3 统一 Executor 配置信任规范 · 独立设计审查**

- **审查对象**：`D:\Research\_publish\IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.md`（700 行）
- **性质**：纯只读独立审查；不修改 R3、不改仓库、不进入实现、不预设通过。
- **审查仓库**：`D:/Research/_publish/online-agent-budget-lab`
- **R-A2 固定源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（源码均经 `git show 305a7d6:<path>` 读取）
- **本轮未运行测试**，报告不含 `TEST-RUN`。

> 证据等级：`SRC` 固定源码事实（路径+符号+基线行号）；`TEST` 测试源码断言；`TEST-RUN` 实际运行测试（本轮无）；`ARCH` 设计推论/审查裁决；`UNKNOWN` 缺乏证据；`TODO` 尚未实现。
> 安全性质判定：`PROVED_BY_PROTOCOL` 仅表示**设计层面推导成立**，不代表形式化验证或实现正确性证明；`CONDITIONALLY_SUPPORTED` 表示依赖未验证前提；`NOT_ESTABLISHED` 表示协议层无法推出。

---

## 最终裁决（前置摘要）

**`APPROVED_WITH_CONDITIONS`**

R3 的核心贡献成立：它正确识别并正面处理了"激活提交点 vs 单调锚点"的顺序冲突，`effective_min` 从 commit record 派生的机制在设计层面确实把"推进锚点"与"提交激活"合并为单一逻辑事件，C1–C6 在文档层面均有明确裁决。但用户点名的三个问题经独立推演后，**均未被完全闭合**：

1. **commit record 的持久化语义被过度假设**：R3 用"原子 rename"代替"掉电后持久化"，把"原子失败即未提交"当作已证事实（`UNKNOWN`），且未定义"什么算已提交"的识别判据（§3/§4-P1）。
2. **双边 ACTIVE 存在 TOCTOU 窗口**：`is_serving` 未校验"生效配置摘要 == commit 绑定摘要"，peer 状态读取机制未定义，激活后应用阶段无重验（§3/§4-场景8）。
3. **版本锚点在快照回滚上保持诚实，但引入一个未定义外部依赖**：R3 全文一致地声明本机不可检测快照回滚，未发现硬性隐含承诺；但时序 6 的恢复路径引用了"远端/审计记录"这一不在本方案对象集合内的组件，需显式标注为方案 C/D 前提（§6）。

另有一项独立发现的接口缺口：`dacl_problems()` 规则 1 改为 `allowed_read_sids ∪ allowed_write_sids` 后，可能让"只允许写、不允许读"的主体触发误判（§2-C3）。以及一处证据引用瑕疵（`canonical.py:80-84`，§7）。

上述均为 `DESIGN_REQUIRED`/`UNKNOWN` 级条件，不构成 C1–C6 重新打开，故判 `APPROVED_WITH_CONDITIONS`；在这些条件被写入规范前，不建议 `APPROVED_FOR_DESIGN_FREEZE`。

---

## 1. Git 门禁与文档完整性

| 检查项 | 预期 | 实测 | 判定 |
|---|---|---|---|
| 分支 | `p2-5-1-…-virgin-digest-binding` | 同名 | PASS |
| HEAD | `7ae47b68c5d9314df163fab843a965503fee1ec5` | 同 SHA | PASS |
| parent | `2f7dc3494db1fb59e168157512e083029293138b` | 同 SHA | PASS |
| 远端权威 SHA | `ls-remote` | `7ae47b6…`，与 HEAD 相等 | PASS |
| worktree / index | 干净 | `status` 仅分支行；cached/unstaged diff 空 | PASS |
| R3 SHA256 | `729fd233…69b4c` | `729fd233f1703c8bce9f715264f2578e7e2e432ab0090714d92ac76c85069b4c` | **PASS** |
| R3 行数 | 700 | 700（50927 B） | PASS |
| 四份前置材料 | 存在 | 三报告属 HEAD（blob `feec84c5`/`58fec425`/`74c6d4e8`）；前置审查报告 33718 B | PASS |
| 基线对象 | 可读 | `cat-file -t 305a7d6` = `commit` | PASS |
| 审查报告 | 执行前不存在 | 不存在 | PASS |
| `AUTO_MERGE.lock` | 保留 | 0 字节，mtime `Dec 4 12:08` | **未触碰** |

**既有现象（非失败）**：remote-tracking ref 仍停 `2f7dc34`、`@{u}` 无法解析（`remote.origin.fetch` 仅单条自定义 refspec）。按约定未 fetch / update-ref / 改配置，仅据 `ls-remote` 判定远端权威状态。审查全程仓库零改动。

---

## 2. C1–C6 审查

### C1 命名消歧 — **关闭**（`ARCH`）

四个对象名 `EXECUTOR_CONFIG_DIRECTORY_MODEL` / `DEPLOYMENT_MANIFEST_MODEL` / `LOCAL_TRUST_ROOT_MODEL` / `MONOTONIC_VERSION_ANCHOR_MODEL` 覆盖四类信任对象（R3 §2.1）；§3–§6 逐对象给出所有者/读者/写入者/认证/防篡改/防回滚/失陷边界。全文未再出现"方案 A/B/C"指代两类不同维度（`SRC` 层旧编号仅作历史承接说明）。R1 的 `allowed_read/write_sids` 与 R2 信任根权限模型在 R3 §9 统一到一套参数，无冲突。**裁决：语义清晰，无跨维度复用残留。**

### C2 激活提交与单调锚点 — **条件关闭**（核心，见 §3/§4）

顺序裁决（选 Y：提交点先于 ACTIVE）的论证在 R3 §7.1 成立：顺序 X 的回滚窗口在本机软件下不可闭合，顺序 Y 只留暂不可服务窗口。这是正确的取舍。`effective_min = max(min_base, max(已提交 commit.config_version))` 在**逻辑层**把两步骤合并。但任务包 C2 的 12 个质询中有 4 项在 R3 中未被文本闭合，见下表与 §3：

| C2 质询 | R3 覆盖情况 | 裁决 |
|---|---|---|
| `min_base` 可信来源 | §5.2/§5.3 ADMIN 带外安装、PROTECTED DACL、Executor 只读 | `ARCH` 覆盖 |
| commit record 认证机制 | §7.2 `signature_b64` 由激活主体/ADMIN 签 | `ARCH` 覆盖；**但签名覆盖字段与"应用层是否校验"未闭合**（§3-TOCTOU） |
| 绑定完整部署身份与双边摘要 | §7.2 绑定 `deployment_id`/双 digest | `ARCH` 覆盖 |
| 不被普通配置替换 | §6.3 存于信任根同域、Executor 只读 | `ARCH` 覆盖（依赖 ACL 实测，`UNKNOWN`） |
| **原子落盘的具体对象和边界** | §8.2 时序5"临时文件+fsync+改名"；§12 T-14 | **未区分原子 rename / 内容持久化 / 目录项持久化 / 多文件事务**（§3-P1） |
| **写入中崩溃 / 掉电 / 磁盘写缓存异常的恢复判据** | 仅处理"原子失败即未提交"干净情形 | **未处理半写/丢失**；且"原子失败"被当作已证（`UNKNOWN`） |
| commit 损坏或缺失 fail closed | §8.2 时序5"不存在→min 仍 1" | 条件成立，但依赖未证的原子性 |
| 重复写同一 `activation_id` 幂等 | §7.2"已用 id 拒绝复用" | 覆盖（拒绝复用≠幂等，语义明确） |
| 相同版本不同摘要是否拒绝 | §4.3 区分 version 与 digest；§8.2 时序7 按 digest 不符拒绝 | `ARCH` 覆盖 |
| 不同 `deployment_id` 版本比较 | §6.2 公式按 `deployment_id` 过滤 | `ARCH` 覆盖 |
| `min_base` 与 commit 不一致的裁决 | 无明确规则 | **缺口**：公式取 max 隐含一致，但未提供冲突检测/告警 |
| 删除旧 commit 后重放旧版本 | §6.2"只追加、不修改、不删除；删除需信任域写权限" | `ARCH` 覆盖（落入场景 4/5/6 保留边界） |

### C3 ACL 契约 — **条件关闭**（发现一处新缺口）

R3 §9 的三层检查（DACL 形状 / 有效权限 / 真实访问）分离清晰；五个 sid 参数语义明确；owner/PROTECTED/父目录/reparse/NULL/空 DACL 均有策略。但任务包 C3 特别质询"**规则 1 是否可能在只允许写、不允许读的主体上产生错误判定**"——**命中缺口**：

- R3 §9.3 把规则 1 检查对象改为 `allowed_read_sids ∪ allowed_write_sids`，判据是"授权主体集合至少一个持有非零 allow ACE"。
- 反例：若 ADMIN 部署主体仅持有 Write ACE（`allowed_write_sids` 成员），Executor SID 因 ACL 配错**没有** Read ACE，则"至少一个非零 allow ACE"仍被 ADMIN 满足 → 规则 1 通过，加载器继续，最终 Executor 实际读不到配置（`ARCH`）。
- `service_sid` 已不再是强制检查对象（正确），但规则 1 应进一步要求"**`allowed_read_sids` 中至少一个（尤其当前 Executor SID）持有覆盖 Read 的非零 ACE**"，而不能被 write-only 主体满足。这是从 R2 遗留下来的检查对象缺口在拆分后的新表现。
- 另：`DELETE_CHILD`（父目录权限）在 §9.4"删除/重命名"行以"Executor 一律无此权限"表述，但未显式列为父目录 DACL 检查项；`WRITE_DAC`/`WRITE_OWNER` 在 §3.1 出现但 §9.2 参数表未给出对应检查规则。属细化项。

**裁决**：规则 1 需补"读主体必须实际持有 Read ACE"的肯定性判据，否则 C3 未完全关闭。

### C4 状态正交性 — **关闭**（`ARCH`）

R3 §10.2 明确五维度：配置版本（`ACTIVE`/`STALE`/`REVOKED`）、密钥（`ACTIVE`/`RETIRED`/`REVOKED`/`COMPROMISED`）、历史材料（`ARCHIVED`）、历史证据结论（`HISTORICALLY_VALID`）、当前授权（`CURRENTLY_AUTHORIZED`）。§7.4 硬约束禁止 `STALE` 表达密钥/归档语义。未发现互相矛盾或不可恢复的组合；`STALE` 与 `REVOKED` 不重叠。**裁决：维度正交成立。** 唯一注意：配置维度 `REVOKED` 与密钥维度 `REVOKED` 同名，R3 靠"适用对象"列区分，实现时须用命名空间前缀避免混淆（细化项）。

### C5 双边激活 — **条件关闭**（核心 TOCTOU，见 §3）

承诺项（commit 绑双 digest、激活前重验、STAGED/ACTIVE 物理分离、单边不放行）在 §7.2/§7.3/§7.6 均有文本。但独立推演发现 `is_serving` 门控缺一项关键校验，且 peer 状态获取机制未定义，见 §3-TOCTOU 与 §4-场景8。**裁决：文本承诺齐全，协议可推导性不足。**

### C6 Windows 实测 — **计划关闭，结果 `UNKNOWN`**

R3 §12 的 16 项测试覆盖七类主体、关键对象与权限，分普通/管理员/TPM 三级，`UNKNOWN` 标注诚实。但针对本轮三个重点，测试矩阵缺两项：① 无"commit 写入中崩溃 / 写入后未 flush 掉电 / 目录项未持久化"的持久性测试（T-13/T-14 只测 kill 进程与 rename 无半写）；② 无"READY 后替换 STAGED 配置"的 TOCTOU 测试（§12 未列）。须补 T-17/T-18（§8）。

---

## 3. 激活协议独立推演（不复述 R3 状态机）

从初始状态独立推演 10 步，每步给出前置条件、写入对象、认证对象、崩溃恢复、是否允许新请求。

| 步 | 动作 | 前置条件 | 写入对象 | 认证对象 | 崩溃恢复 | 新请求 |
|---|---|---|---|---|---|---|
| 1 | ADMIN 生成新配置+清单 | 信任环境 | STAGED 载体 | 无 | 无状态变更 | 允许（旧 ACTIVE） |
| 2 | 签清单 | ADMIN 私钥在手 | 清单 `signature_b64` | 清单 body | 重签 | 允许 |
| 3 | 两端 STAGED | 路径规范 | 两端 staging 文件 | 无 | 保留 staging | 允许 |
| 4 | 两端 VERIFIED | 信任根可读 | 结果（内存/证据 `TODO`） | 清单签名+双 digest+key state | 须重验（`TODO`） | 允许 |
| 5 | 两端 READY | VERIFIED 通过 | READY 报告 | READY 签名/认证通道 | 失效，重跑 | 允许 |
| 6 | 激活前重验 | 两端 READY | 无（重算 digest） | STAGED 配置 vs 清单 | 退回 RECOVERY | 允许 |
| 7 | 提交 commit record | 重验通过 | `committed_records` 追加 | commit `signature_b64` | **见 §4-P1（未闭合）** | 视实现 |
| 8 | Service 应用 ACTIVE | commit 存在 | 本地生效配置引用 | **未定义是否重验 digest** | 见 §4-场景5/6 | 单边拒绝 |
| 9 | Executor 应用 ACTIVE | commit 存在 | 本地生效配置引用 | **未定义是否重验 digest** | 见 §4-场景5/6 | 单边拒绝 |
| 10 | `is_serving` 开放 | 两端 ACTIVE | 无（门控判定） | `local_commit==peer_commit` | **TOCTOU，见下** | 允许 |

### 3.1 三个核心问题的独立结论

#### 问题 A：commit record 是否真的具有可恢复的持久化语义 —— **未闭合**（`ARCH` + `UNKNOWN`）

R3 §8.2 时序5 的断言"因提交点是单一原子写，失败即未提交，不产生半推进的 min，故不会卡死"依赖三个未被证明的前提：

1. **原子 rename ≠ 掉电后持久化成功**。NTFS 上 `MoveFileEx(replace)` 的目录项更新在写缓存中，掉电时可能未落盘。R3 §12 T-14 写"临时文件+fsync+改名 原子（无半写）"——这只验证可见性原子（并发读者看不到半文件），**未验证持久性原子**（重启后 rename 是否保留）。任务包特别要求"不能将原子 rename 直接等同于掉电后持久化成功"，R3 未文本区分二者。判 `UNKNOWN`。
2. **"什么算已提交"无识别判据**。R3 §6.2 用 `committed_records` 集合推导 min，但没有定义：临时文件与正式文件的命名/标记规则、半写文件如何识别并排除、加载时是否按签名完整性筛选。若加载器把半写的临时文件计入集合，`effective_min` 会被错误抬高 → 真正卡死。这是 R3 声称已消除的"卡死"风险以另一种形式回归。判 `DESIGN_REQUIRED`。
3. **多文件事务不存在**。commit record、Service 配置、Executor 配置是三个独立文件对象。R3 §7.1 称"同域原子写入"缓解卡死，但未定义这三者如何原子提交。若在 commit 落盘后、两端配置应用前掉电，系统进入 §4-场景4（可恢复，方向唯一），但"卡死风险被缓解"的结论依赖"STAGED 配置已持久存在"——同样受前提 1 约束。判 `CONDITIONALLY_SUPPORTED`。

**结论**：`effective_min` 的合并语义在**逻辑模型**成立，但在**持久化模型**未闭合。R3 应显式增加一条"提交成功判据"（如：commit 文件签名有效 + 内容 digest 自洽 + 已 fsync 文件与父目录 + 通过启动重验），并把 §8.2 时序5 的断言从 `ARCH` 降为 `UNKNOWN` 直至 §12 补测。

#### 问题 B：双边 ACTIVE 是否存在 TOCTOU 窗口 —— **存在，未闭合**（`ARCH`）

1. **激活后应用阶段无重验**（步骤 8/9）。R3 §7.3 的重验发生在提交点落盘**之前**。在"重验通过 → 两端应用 STAGED 配置"之间存在窗口：若 STAGED 配置被替换（ADMIN 失陷/配置目录 ACL 漏洞，场景 4/5）或因写缓存产生不一致，两端应用的是与 commit 绑定 digest 不同的内容。R3 文本未要求"应用时再次校验 digest == commit 绑定值"。
2. **`is_serving` 未校验生效配置摘要**（§7.6）。门控条件为 `local_state==ACTIVE AND peer_state==ACTIVE AND local_commit==peer_commit AND key_ok`，**缺少** `local_effective_config_digest == commit.{service|executor}_config_digest` 与 `peer_effective_config_digest == ...`。因此"两端持有同一 commit"并不推出"两端加载同一摘要配置"——这正是 R3 P2（双端摘要一致）想保证却未写入门控的性质。
3. **peer 状态读取机制未定义**。R3 未说明 `peer_state`/`peer_commit_record` 从何而来（IPC 查询？共享文件？）。跨进程读取必然存在时刻差：Service 在 t1 读到 peer ACTIVE，t2 放行请求，而 Executor 在 t1..t2 之间崩溃/回滚。这是教科书式 TOCTOU，R3 没有把门控检查与请求处理绑定在同一原子上下文。
4. **进程重启后部分加载**。步骤 8/9 分端持久化，重启时若一端已应用、一端未应用，`is_serving` 因 peer 状态不一致应为 false（R3 §7.6 覆盖），但因缺摘要校验，若两"未应用"端都回退到同一旧 commit，可能误判为 serving（见 §4-场景9）。

**结论**：TOCTOU 窗口客观存在。最小修订：把 `is_serving` 扩展为"两端 state=ACTIVE + 两端生效配置摘要均等于 commit 绑定摘要 + peer 状态经认证且在新鲜窗口内"，并在配置应用入口强制重验 digest。

#### 问题 C：版本锚点是否被错误当成防整机快照回滚机制 —— **未发现硬性隐含承诺，但有一处外部依赖缺口**（`ARCH`）

逐节核查 R3 全部涉及快照/回滚/新鲜性的表述：§2.2 场景6、§2.3 保证3、§5.1 失陷边界、§5.3.4、§6.4 表、§8.1 保留边界、§8.2 时序6、§12 T-15、§14 U2、§15.1——**一致声明本机方案 A 不可检测整机快照回滚，签名仍真但新鲜性失效**。未发现任何章节反向承诺本机可检测。此点 R3 处理正确。

但 §8.2 时序6 的恢复路径写"若远端/审计有更高 `activation_id` 记录可发现不一致 → `RECOVERY_REQUIRED`"——这里的"远端/审计记录"**不在 R3 §2.1 四类对象集合内，也不在 §6.4 选定的方案 A（本机 ACL 状态）内**，属于 §6.4 第三/四行（TPM/远程）才有的能力。R3 未标注这一依赖，读者可能误读为方案 A 自带检测。判 `DESIGN_REQUIRED`：应显式声明"方案 A 下该分支不存在，本地视为 v1 有效；'远端/审计记录'仅为方案 C/D 升级后的可选检测源"。

---

## 4. 故障时序（独立推演 10 种，含任务包要求的全部场景）

| # | 场景 | 能否检测 | 是否允许服务 | 是否可恢复 | 恢复方向 | 重复业务请求 |
|---|---|---|---|---|---|---|
| 1 | commit 写入前崩溃 | 能（无 commit，重验仍 v1） | 允许（v1） | 是 | 重跑激活 | 否 |
| 2 | commit 写入中崩溃（半写临时文件） | **未定义**（§3-A2 无识别判据） | 依实现；应拒绝 | **不确定**（可能误计 min 而卡死） | 应丢弃半写重跑 | 否 |
| 3 | commit 写入后立即掉电（未 flush） | `UNKNOWN`（rename 持久性未测） | 依重启可见 commit 而定 | 条件可 | 若有 commit 向前；无则 v1 | 否 |
| 4 | commit 已提交、两端均未 ACTIVE | 能（读 commit） | 拒绝（`is_serving=false`） | 是 | 向前应用 | 否 |
| 5 | Service ACTIVE 后 Executor 崩溃 | 能（peer 不一致） | 拒绝 | 是 | 向前应用 | 否 |
| 6 | Executor ACTIVE 后 Service 崩溃 | 能（对称） | 拒绝 | 是 | 向前应用 | 否 |
| 7 | 激活决定被重放 | 能（已用 id + digest 不符） | 拒绝 | 是 | 维持当前 | 否 |
| 8 | 配置文件在 READY 后被替换 | **部分**（提交前重验能检出；提交后应用阶段无重验 → 可能漏检） | **取决于是否漏检** | 漏检则进错误状态 | 应补应用时重验 | 否（但配置错误） |
| 9 | commit record 丢失 | `UNKNOWN`（依赖持久化） | 若两端回退到同一旧 commit，`is_serving` 可能误判 true（§3-B4） | 条件可 | 需摘要校验兜底 | 否 |
| 10 | 整机快照恢复到旧状态 | **本地不能**（方案 A）；依赖未定义的"远端/审计记录" | 本地视为 v1 有效 | 带外 | 无本地方向 | 否（但新鲜性失效） |

**补充推演**：`min_base` 与 commit 不一致（C2 质询 11）——R3 公式取 max 隐含"高者胜"，但无冲突检测。若 `min_base` 被管理员误配高于已提交 commit 的 `config_version`，系统以满足 max 的 min 运行；若回滚 commit 后 config 低于 min，fail closed。无安全降级，但缺运维告警，判细化项。

---

## 5. 安全性质（协议可推导性判定）

| 性质 | R3 声称 | 独立判定 | 依据 |
|---|---|---|---|
| 提交版本不可回退（P1） | 提交点先行 + min 派生 | `CONDITIONALLY_SUPPORTED` | 逻辑层成立；依赖 commit 原子持久化（§3-A，`UNKNOWN`）与 ACL 正确（`UNKNOWN`）；管理员/快照失陷下 R3 自认失效 |
| 双端摘要一致（P2） | `is_serving` commit 相等 | **`NOT_ESTABLISHED`** | 门控未校验生效配置摘要 == commit 摘要；peer 读取机制未定义（§3-B2/B3） |
| 单边 ACTIVE 不放行（P3） | `is_serving` 门控 | `CONDITIONALLY_SUPPORTED` | 门控条件含 peer=ACTIVE，但跨进程读取 TOCTOU 未消除（§3-B3） |
| 激活决定不可重放（P4） | activation_id 单调+已用拒绝+签名 | `CONDITIONALLY_SUPPORTED` | 已用 id 集合存于 commit，依赖 commit 持久化；commit 丢失则重放防护弱化 |
| 未知密钥 fail closed（P5 部分） | key state 检查 | `PROVED_BY_PROTOCOL` | §5.3/§7.3 明确，且 `SRC` 支持 `from_config_file` 现有 fail-closed 行为 |
| 未知版本 fail closed（P5 部分） | effective_min 比较 | `CONDITIONALLY_SUPPORTED` | 依赖 min 内容正确（§3-A2 半写风险） |
| 恢复不重放历史业务请求（P6） | 恢复只推进配置激活 | `CONDITIONALLY_SUPPORTED` | 设计意图明确；但恢复流程接口未定义，无法从协议排除误调用 replay 入口（`SRC` replay 入口 `journal_backed_executor.py:912-950` 存在） |

**判定说明**：7 项性质中仅 1 项 `PROVED_BY_PROTOCOL`、5 项 `CONDITIONALLY_SUPPORTED`、1 项 `NOT_ESTABLISHED`。P2 是本轮最需要修订的性质——它是 C5 的核心承诺，却在门控定义中缺少对应的校验项。

---

## 6. 攻击者模型（9 类分别判定）

| 攻击者 | R3 覆盖 | 配置篡改 | commit 回滚 | 清单伪造 | 可检测性 | 系统动作 |
|---|---|---|---|---|---|---|
| 普通用户 | §2.2 #1 | 不能（ACL 正确前提） | 不能 | 不能 | 验签/digest 失败 | fail closed `ARCH`+`UNKNOWN` |
| 其他 Executor | §2.2 #2 | 不能读则不能写 | 不能 | 不能 | DACL **仅形状**检查 | fail closed `ARCH`+`UNKNOWN` |
| Service 账户 | **R3 未单列** | 未定义 | 未定义 | 未定义 | 未定义 | **`DESIGN_REQUIRED`**：Service 是 commit 共见者与 READY 接收端，若失陷可伪造 READY/peer 状态 → 直接冲击 P3 |
| Executor 账户（进程被攻陷） | §2.2 #3 | 不能 | 不能 | 不能 | 验签+版本 | fail closed `ARCH`+`UNKNOWN` |
| 部署管理员（ADMIN） | §2.2 #4（并入 Administrators） | 能 | 能 | 能（自有 key） | 本地不能 | 来源真实性失效；**R3 未区分 ADMIN 与 Administrators/SYSTEM 的能力差**，`DESIGN_REQUIRED` |
| Administrators | §2.2 #4 | 能 | 能 | 能 | 本地不能 | 失效 `ARCH` |
| SYSTEM | §2.2 #5 | 能 | 能 | 能 | 本地不能 | 失效 `ARCH` |
| 可恢复旧磁盘快照者 | §2.2 #6 | 能 | 能 | 不能（无私钥） | 本地不能（`§8.2` 时序6） | 新鲜性失效 `ARCH`+`UNKNOWN` |
| TPM/远程单调状态不可用者 | **R3 未单列** | — | — | — | — | `DESIGN_REQUIRED`：方案 A 未依赖 TPM/远程，其不可用时退化为方案 A 保证边界，应显式声明 |

**裁决**：R3 §2.2 的 7 类分级漏掉"Service 账户失陷"与"TPM/远程不可用"两类，且把"部署管理员（ADMIN）"与"Administrators/SYSTEM"合并（§2.2 #4 把 ADMIN 描述为可用自有 key 重签——但 ADMIN 是签名主体，失陷即签名私钥失陷，与 Administrators 靠 OS 强制权限的能力不同）。任务包要求"不把不同权限级别的攻击者合并为模糊的本机攻击者"，故此项须补。

---

## 7. 固定源码兼容性（`git show 305a7d6:`）

| 核对项 | R3 表述 | 基线实际事实 | 裁决 |
|---|---|---|---|
| Executor 身份绑定 | §11 引用 `_require_local_identity` | `journal_backed_executor.py:711-727` 比对本地 SID 解析值与已签名 INTENT.executor_id | `SRC` 吻合 |
| Service SID 信任来源 | §4.3/§9.2 `service_sid` 外部可信输入 | `journal_identity.py:558-575` `from_config_file` 文档明确 SID 来源为 `ServiceConfig.journal_service_sid`（ADMIN provisioned），"never guesses from DACL" | `SRC` 吻合 |
| 配置加载接口 | §9.2 拟扩展五参数 | 基线仅 `service_sid`/`allowed_sids`/`forbidden_write_sids` 三关键字（`:558-562`），无 `allowed_read_sids`/`forbidden_read_sids`/`manifest` | 新接口 `TODO`，R3 未写成已实现，`SRC` 吻合 |
| ACL 检查接口 | §9.3 规则 1/2/4 | `journal_fileacl.py:274-369`：规则 1 要求 allowlist 中至少一个非零 allow ACE、规则 4 DENY 覆盖双读写、`:349-358` `service_trusted=allowed_sids|WELL_KNOWN_ALLOW_SIDS`；`DaclView`（`:149-163`）无 owner | `SRC` 吻合；C3 缺口见 §2 |
| Journal Entry 验签 | §11.1 单一 verify_key | `journal.py:221-244` 单 key 注入；`journal.py:36-43` 明确抗回滚是部署要求 | `SRC` 吻合 |
| `JournalClient` 信任边界 | §11.1 不验签 | `journal_client.py:66-70,181-207` 仅 RPC 与形状校验 | `SRC` 吻合 |
| 生产装配缺失 | §1.2/§14 U7 `PRODUCTION_WIRING_ABSENT` | 全树 `from_config_file` 仅定义（`:558`）与内部 `for_production`（`:695`）；`require_production_identity=True` 仅错误消息字面（`journal_backed_executor.py:684`） | `SRC` 吻合 |
| Service 归属检查 | §11.1 | `journal_service.py:346-352` `_require_entry_owner` 异属 `READ_FORBIDDEN` | `SRC` 吻合 |
| **规范化 digest 原语引用** | §4.1/§7.5 称 "`canonical.py:80-84` 原语可复用" | `canonical.py:80-84` 实为 `verify_signature`；规范化体原语为 `canonical_json_bytes:13`、`digest:30` | **证据引用瑕疵**：行号指向验签函数而非规范化 digest 原语。实质结论（原语存在可复用）成立，但行号错误，须更正为 `:13`/`:30` |

**D 部分总裁决**：R3 对源码能力边界的陈述准确，未把新设计写成现有代码已支持。唯一瑕疵是 `canonical.py:80-84` 行号引用错误（`ARCH` 层面的证据标注问题，不影响安全语义，但应修正）。

---

## 8. Windows 实测充分性

R3 §12 的 16 项测试覆盖主体（Service/Executor/普通用户/第二 Executor/SYSTEM/Administrators/ADMIN）、对象（Service 配置/Executor 配置/清单/信任根/锚点是"信任根/锚点"合并项 T-05/Journal 数据）、操作（读写删改名改 DACL/owner/父目录/reparse/继承/DENY-ALLOW/pipe/激活恢复/原子性/快照）。分级（普通/管理员/TPM）合理。

**不足（针对本轮三个重点）**：

- **缺持久性专测 T-17**：commit 写入中 kill + 写入后强制掉电（禁用写缓存刷新）+ 重启后检查 rename 是否保留 / 半写文件是否被识别排除 / 目录项是否持久化。前置：管理员权限改电源与缓存策略；操作主体：ADMIN；预期：要么 commit 完整可读，要么整条回滚为未提交；失败行为：`RECOVERY_REQUIRED`；证据：重启前后 commit 目录字节快照 + 事件日志。对应 §3-A。
- **缺 TOCTOU 专测 T-18**：两端 READY 后、commit 提交前替换 STAGED 配置，以及 commit 提交后、应用前替换 STAGED 配置；验证激活主体重验与应用时重验是否都能检出。前置：双账户+ADMIN；预期：两次替换均在对应重验点被检出并 fail closed；失败行为：若应用后仍能 serving 则 P2 不成立；证据：digest 比对日志。对应 §3-B。
- T-05 把"信任根/锚点"合并，建议拆分为两个对象分别测（锚点是派生来源，语义独立）。
- T-16"同域/独立域对照"是边界确认，建议明确"方案 A = 同域，预期可回滚；方案 D = 独立域，预期可检测"，避免测试者误以为方案 A 应通过。

---

## 9. 冻结建议

| 决策对象 | 当前设计 | 可实现性 | 关键依赖 | 未决风险 | 冻结建议 |
|---|---|---|---|---|---|
| 配置目录 | 独立 Executor 目录，Executor 只读 | 可实现（`ARCH`） | PROTECTED DACL、父目录 traverse | Windows 有效访问 `UNKNOWN` | 可冻结为设计，实测另行 |
| 部署清单 | ADMIN 签名，绑双 digest | 可实现（`SRC` 原语在） | 信任根 key_id | 原语行号引用错误（§7） | 更正引用后冻结 |
| 本机信任根 | 本机 PROTECTED 文件，Executor 只读 | 可实现（`ARCH`） | ADMIN 带外安装 | 管理员/快照失陷 `ARCH` 边界 | 可冻结（边界已诚实） |
| 单调锚点 | commit 派生 `effective_min` | **条件可实现** | **commit 原子持久化（未证）** | 半写/丢失/目录项持久化 `UNKNOWN` | **补充提交成功判据后冻结** |
| 激活决定 | commit 绑双 digest+签名 | 可实现（`ARCH`） | 激活主体签名密钥 | 签名覆盖字段与应用校验未闭合 | 条件冻结 |
| 双边状态机 | 8 态+is_serving | **协议不完整** | peer 状态机制未定义 | TOCTOU `ARCH` | **补 `is_serving` 摘要校验后冻结** |
| ACL 契约 | 五 sid 参数+三层检查 | 可实现（`SRC` 部分在） | 规则 1 改造 | write-only 主体误判（§2-C3） | **补肯定性 Read ACE 判据后冻结** |
| 密钥生命周期 | 四类密钥+6 状态 | 可实现（`ARCH`） | 撤销传播 | 离线传播 `DESIGN_REQUIRED`/`UNKNOWN` | 可冻结（属后续阶段） |
| 历史证据 | 分离规则，边界属 R-C | 设计清晰 | 归档载体 | `TODO`/R-C 边界 | 可冻结边界，不实现 |
| Windows 实测 | 16 项计划 | 计划完整 | 双账户环境 | 缺 T-17/T-18；结果 `UNKNOWN` | 补测项后作为验收计划 |

**分档结论**：
- **可直接冻结**：配置目录模型、部署清单字段（更正引用后）、信任根模型、密钥生命周期、历史证据边界、R-B/R-C 接口边界。
- **需补充后冻结**：单调锚点（提交成功判据）、双边状态机（`is_serving` 摘要校验+peer 机制）、ACL 契约（规则 1 肯定性判据）、激活决定（签名覆盖字段与应用校验）。
- **必须等 Windows 实测**：§12 全部 `UNKNOWN` 项 + 新增 T-17/T-18。
- **属未来 R-B/R-C**：Store 归属、Receipt V4/公钥注册表、历史归档载体、H1′/H2 `DESIGN_HOLD` 解除。

**是否批准形成统一设计规范**：批准（R3 已达 `READY_FOR_INDEPENDENT_DESIGN_REVIEW` 的实际质量），但不批准直接 `APPROVED_FOR_DESIGN_FREEZE`——须先落实 §10 四项前置条件。

---

## 10. 未决问题与后续条件

**冻结前必须落实（4 项，`DESIGN_REQUIRED`）**：

1. **提交成功判据**：定义 commit record 纳入 `committed_records` 的充要条件（签名有效 + digest 自洽 + 文件与父目录 fsync + 启动重验通过），并明确临时文件/半写文件的识别与排除规则；把 §8.2 时序5 的原子性断言降为 `UNKNOWN` 直至 T-17 通过。
2. **`is_serving` 摘要校验**：扩展门控为"两端 ACTIVE + 两端生效配置摘要均等于 commit 绑定摘要 + peer 状态经认证且在新鲜窗口内"；定义 peer 状态获取机制；在配置应用入口强制重验 digest（关闭 TOCTOU）。
3. **ACL 规则 1 补强**：在 `allowed_read_sids ∪ allowed_write_sids` 的"存在非零 allow ACE"基础上，追加"当前 Executor SID（或 `allowed_read_sids` 中至少一个读主体）持有覆盖 Read 的非零 ACE"的肯定性判据；显式列出 `DELETE_CHILD`/`WRITE_DAC`/`WRITE_OWNER` 检查规则。
4. **攻击者模型补全**：单列"Service 账户失陷"与"TPM/远程单调状态不可用"，把 ADMIN 与 Administrators/SYSTEM 分开描述。

**应修正（2 项）**：

5. `canonical.py:80-84` 引用更正为 `canonical_json_bytes:13` / `digest:30`（§7）。
6. §8.2 时序6 的"远端/审计记录"显式标注为方案 C/D 前提；方案 A 下该分支不存在，本地视为 v1 有效（问题 C）。

**Windows 实测补充（2 项，`UNKNOWN`）**：T-17 持久性、T-18 TOCTOU（§8）。

**边界声明**：本轮未修改 R3、未改仓库任何文件、未提交推送、未运行测试或部署脚本、未执行 fetch/update-ref / 改 refspec、`AUTO_MERGE.lock` 未触碰。报告仅写在仓库外：`D:\Research\_publish\IAM-R-A2-R3-INDEPENDENT-DESIGN-REVIEW.md`。

**最终裁决**：`APPROVED_WITH_CONDITIONS`。完成后停止，等待下一轮审查；不修改 R3、不实现代码、不解除 H1′/H2 `DESIGN_HOLD`、不进入 R-B/R-C、不宣布生产安全。
