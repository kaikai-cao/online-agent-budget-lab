# IAM-R-A2-R3.1 独立设计审查（反例驱动）

**报告性质**：只读、反例驱动的独立设计审查。目标不是复述或合理化 R3.1，而是**尝试推翻其关键安全性质**。

- **审查对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.1.md`（Git Blob `6b4f372a9c620ce93dce3c8a80a241ffdb955932`，1204 行）
- **仓库基线**：`1525b8ef6d835107a7e8416198327e6197a08191`（parent `7ae47b68c5d9314df163fab843a965503fee1ec5`）
- **原始源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有源码行号均对应此固定提交）
- **证据等级**：`SRC` 固定源码事实 / `TEST` 测试源码断言 / `TEST-RUN` 本轮实际运行（**本轮无**）/ `ARCH` 设计推论 / `UNKNOWN` 缺证据 / `TODO` 未实现
- **最终裁决**：`REJECTED`（不得冻结；需 R3.2 定向修订后重审）

---

## 1. 固定基线与 Git 门禁

| 检查项 | 预期 | 实测 | 结论 |
|---|---|---|---|
| 分支 | `...virgin-digest-binding` | 同名 | PASS |
| HEAD | `1525b8ef…` | `1525b8ef6d835107a7e8416198327e6197a08191` | PASS |
| Parent | `7ae47b6…` | `7ae47b68c5d9314df163fab843a965503fee1ec5` | PASS |
| `ls-remote` 权威 SHA | `1525b8ef…` | `1525b8ef…` | PASS（与 HEAD 一致） |
| worktree / index | clean | clean | PASS |
| R3.1 在 HEAD 树 | 存在 | 存在，Blob `6b4f372a…` | PASS（与任务包给定 SHA 完全一致） |
| R3 在 HEAD 树 | 存在 | Blob `4c606b78…` | PASS |
| 目标审查报告 | 不存在 | 不存在（HEAD 与工作区均无） | PASS |
| 源码基线对象 | 可用 | `cat-file -t` = commit | PASS |
| `AUTO_MERGE.lock` | 保持原样 | 0 字节残留，未触碰 | 记录 |

源码全部经 `git show 305a7d6:<path>` 读取，**未**用当前 HEAD 源码替代历史基线。本轮**未运行测试**，报告无 `TEST-RUN` 证据。remote-tracking ref 状态另行在第 10 节如实报告。

## 2. R3.1 文档完整性与审查范围

R3.1 = R3 原文（§0–§15，**逐字保留**）+ 第二部分（§16–§25，最终协议）。审查以**第二部分为准**，并与第一部分保留文本交叉检查是否冲突。

重点读取：§17（C7 Commit Record）、§18（C8 服务门控）、§19（C9 ACL）、§20（C10 攻击者模型）、§21（源码修正）、§22（故障时序）、§5.2（信任根字段）、§7.2/§7.3（commit 结构/激活前置）、§2.2（攻击者分级）；交叉核对 R3 §6.2（`effective_min` 公式）、§7.6（单边 ACTIVE）。

源码证据落点（均 `SRC`，固定基线）：
- `canonical_json_bytes:13` / `sha256_hex:26` / `digest:30` / `verify_signature:80`（`canonical.py`）
- `DaclView:149-163`（allow/deny 为**按 SID 的 OR 掩码**，不保留 ACE 顺序）、`dacl_problems:274-395`（`journal_fileacl.py`）
- `from_config_file:558`（`allowed_sids == (service_sid,)` 在 `:666`）、`for_production:515`、`resolve:701`（`journal_identity.py`）
- `require_production_identity:668/681/684`、`_require_local_identity:711`（`journal_backed_executor.py`）
- `_get_entries_from:306`、`_require_entry_owner:346`、`verify_integrity:336/339`（`journal_service.py`）
- `AuthorityJournal:221`、单一 `verify_key` 注入 `:230-244`、`:537`（`journal.py`）；抗回滚注释 `journal.py:36-43`

---

## 3. C7-A 独立裁决：恢复判据存在循环定义 —— `NOT_ESTABLISHED`（高风险）

### 3.1 循环的形式化

R3.1 §17.2 定义（`ARCH`）：

```
COMMITTED(c) := exists_final_path ∧ canonical_parse_ok ∧ body_digest_selfconsistent
             ∧ signature_valid ∧ deployment_matches
             ∧ version_ge_min(c.config_version)        ← 依赖 effective_min
             ∧ activation_monotonic ∧ dual_digest_bound
committed_records := { c : COMMITTED(c) }
effective_min      := max(min_base, max(c.config_version for c in committed_records))
```

代入后：`committed_records := { c : … ∧ c.config_version ≥ max(min_base, max(d.config_version for d in committed_records)) … }`。这是一个**自指不动点方程**。R3.1 §17.2 称其为"充要条件"，但：

1. **未定义不动点求解规则**：没有说明是"最小不动点"、按什么顺序迭代、迭代到什么条件停止。§17.2 把 `version_ge_min` 写成与其他七个谓词并列的独立断言，但它的取值依赖整个集合本身。
2. **§17.2 与 §17.4 谓词集不一致**：§17.2 的"充要条件"里**没有**序列连续性谓词（只有 `activation_monotonic`：单调、未复用）；而 §17.4 表格要求"多条记录版本不连续（跳号）→ fail closed"。集合 `{1,3}`（缺 2）在 §17.2 下单调且未复用 —— **通过**；在 §17.4 下跳号 —— **拒绝**。**同一组记录，两份判据给出相反结论**（`ARCH`）。
3. **§17.5 的 `ANCHOR_INCONSISTENT` 又引入第三条裁决路径**：`min_base > max(committed)` 时进入 `RECOVERY_REQUIRED`，与 §17.2 的 max 公式语义并存但未说明优先级。

### 3.2 三个具体记录序列推演

记号：`c_v` = `config_version=v` 的 commit，`a#` = `activation_id`，`min_base=1`。

**序列 S1 —— 正常升级 v1→v2**
- 迭代0：`committed_records=∅` → `effective_min=1`。
- `c_1(a1)`：`1≥1` ✓，其余谓词通过 → 入集。
- `c_2(a2)`：`2≥max(1,1)=1` ✓ → 入集。
- 终态 `{c_1,c_2}`，`effective_min=2`。
- **裁决**：只有显式采用"从空集起按 activation_id 升序迭代、以已入集版本重算 min"才闭合。R3.1 §17.2 **没有写出这条算法**；靠读者补。这是规范缺口，不是措辞问题（`ARCH`）。

**序列 S2 —— `c_1,c_2,c_3` 中 `c_2` 损坏**
- 按 §17.2 逐条独立判：`c_1` 入集；`c_2` 解析失败 → 不入集；`c_3`：`3≥max(1,1)=1` ✓、`a3` 单调未复用 ✓ → **入集**。终态 `{c_1,c_3}`，`effective_min=3`，`a#` = 1,3（有跳号）。
- 按 §17.4：`c_2` 损坏 → 全局 fail closed → `RECOVERY_REQUIRED`；且 `a1→a3` 跳号 → `RECOVERY_REQUIRED`。
- **裁决**：§17.2 得出"提交 v3 并放行"，§17.4 得出"停机"。**二者互斥，规范未规定谁优先** —— 可实现为两种不同系统（`ARCH`）。反例成立。

**序列 S3 —— 删除最高版本 `c_3`**
- 删除前：`{c_1,c_2,c_3}`，`effective_min=3`，对外服务 v3。
- 攻击者（具备 commit 目录写权限，见 §20 #7/#8）删除 `c_3`。
- 重启：§17.2 扫描得 `{c_1,c_2}`，`effective_min=max(1,2)=2`；`c_2` 的 digest 与自身 commit 绑定一致 → `LOCAL_CONFIG_VALID=true` → `IS_SERVING=true`，系统接受 v2。
- **裁决**：v3 曾是已提交并已服务的版本，现被 v2 取代而**本地无任何检测**。R3.1 §17.4 自己承认"删最高号且无外部锚点则本地不可检测（`UNKNOWN`）"。这与 §24 把 C7 标为"已关闭"直接冲突（`ARCH`）。P1 "已提交版本不可回退"在方案 A 下**不成立**。

### 3.3 C7-A 结论

`effective_min` 是从 `committed_records` **派生**的量，不是独立单调状态；删除记录即降低 min。R3.1 §6.2 "commit record 只追加、不修改、不删除"是设计意图，不是强制机制（§17.4 承认删除可行）。**必须**给出：按 `activation_id` 排序的前序逐条算法、前序状态定义、版本单调与 id 连续的关系、重复 id / 序列缺失 / 分叉的判定、以及正常清理与恶意删除的可区分性（当前不可区分）。缺失任一项，`COMMITTED(c)` 都不是可执行的判定规则。

---

## 4. C7-B 独立裁决：恢复验证不保证掉电后不回滚 —— `NOT_ESTABLISHED`（最高风险）

### 4.1 直接回答用户核心问题 1

> **问题**：系统是否可能曾经使用过 v2，掉电后却因为 commit 丢失而接受 v1？

**回答：是。且这是 R3.1 当前协议无法检测、无法排除的真实路径。**

### 4.2 反例时序 C（"服务过 v2 → 掉电 → 接受 v1"）

| 时刻 | 事件 | R3.1 对应章节 | 状态 |
|---|---|---|---|
| t0 | `committed={c_1}`，`effective_min=1`，服务 v1 | §17.2 / §18.5 | 正常 |
| t1 | ADMIN 激活 v2；写 commit 临时文件、`FlushFileBuffers`、`MoveFileEx` 到正式路径、目录 flush；**本地快验（§17.1 步骤3）通过** | §17.1 步骤 1–6 | "有效候选" |
| t2 | 进程**不重启**，直接把 v2 载入不可变快照，`LOCAL_CONFIG_VALID=true`、`LOCAL_ACTIVE=true`；方案 C 默认无 peer 确认 → `IS_SERVING=true` | §18.2 / §18.3 / §18.5 | **v2 对外服务** |
| t3 | 请求 R1 在 v2 下执行，产生业务副作用 E1（授权、Journal INTENT/RESULT、签名 receipt 等） | §11 / §18 | 副作用已落地 |
| t4 | 突然掉电。v2 commit 的 rename 因目录项/写缓存未持久化而丢失（§17.3 明确 `UNKNOWN`） | §17.3 | —— |
| t5 | 重启。§17.2 检 v2 正式路径**不存在** → §17.4 "正式路径缺失 → 该 activation 未提交 → 维持旧 min" → `committed={c_1}`，`effective_min=1` | §17.2 / §17.4 | v2 被判"从未提交" |
| t6 | 载入 v1，`IS_SERVING=true`，继续服务 | §18.5 | **系统回退到 v1** |

**失败结果**：v2 下产生的副作用 E1 保留，系统状态却回到 v1。本地**无任何机制**区分"t1 后从未服务 v2"与"t2–t3 服务过 v2 后丢失 commit"——两种情形在重启后呈现完全相同（正式路径缺失）。

### 4.3 根本性缺口：提交判据不是首次服务的 precondition

- §17.1 第 7 步"恢复时记录通过验证并被认定为已提交"被定义为**唯一**提交判据。
- 但 §7.5 的 10 步激活流程、§18.3 的应用流程**都不要求重启**，也不要求在首次服务前执行第 7 步。
- 于是存在一个规范明确允许的状态：**已对外服务、但按定义尚未提交**。§18.2 `LOCAL_COMMIT_VALID` 写"满足 §17.2 提交判据（恢复时验证通过）"，在从未重启的进程里，这只可能是 §17.1 步骤 3 的"本地快验"，**不是**第 7 步的"恢复时验证"。R3.1 把两者混为一谈（`ARCH`）。
- §17.3 声称掉电致激活未生效"只是可用性事件（可重试），不会回退到已提交版本"——这句话**仅在 v2 从未服务时成立**。一旦 t2–t3 发生，"回退"就是安全/一致性事件，不是可用性事件。E1 无法被"重试"抹掉。

### 4.4 intent log 无法提供检测

§17.3 模型 A 步骤 6 写 intent log（`APPEND + flush`），称"仅用于区分提交中崩溃与从未提交"。但：
- §17.2 的 `COMMITTED(c)` 谓词集**不含** intent log；
- §17.4 的 12 类恢复识别表**没有** intent log 任何一行；
- 因此 intent log 对提交判定与服务门控**无影响**，是纯诊断信息。
- 后果：**唯一可能记录"曾尝试提交 v2"的本机状态被排除在判据之外**。t5 的"正式路径缺失"因此无法被识别为"曾服务过 v2"。R3.1 自建的机制恰恰无法检测自己承认的风险（`ARCH`）。

### 4.5 四种故障时序（A–D）

| 场景 | 检测 | 服务门控 | 是否可恢复 | 是否重复业务请求 |
|---|---|---|---|---|
| **A** 临时文件写入中崩溃 | `.tmp` 路径可检（§17.4） | 未提交，v1 继续 | 清理重试 | 否（v2 未服务） |
| **B** 原子替换后、服务激活前掉电 | rename 是否保留 `UNKNOWN`（§17.3） | 保留且验签通过→v2；否则→v1 | 可重试 | 否（v2 未服务） |
| **C** v2 已服务后掉电、commit 丢失 | **无本地检测**（正式路径缺失 ≡ 从未提交） | 回退 v1，`IS_SERVING=true` | 只能带外 | **是——v2 副作用 E1 已在 v1 语义外存在** |
| **D** commit 存在、intent log 丢失/损坏 | §17.2/§17.4 均无 intent log 规则；commit 有效则照常提交 | v2（intent log 不影响） | —— | 否，但暴露 intent log 非判据 |

场景 C 是决定性反例：它同时击穿 P1（已提交版本不可回退）与 P6（恢复不重放历史业务请求）。

---

## 5. C8 独立裁决：方案 C 放弃 P3，且 §18.2 与 §18.5 直接矛盾 —— `NOT_ESTABLISHED`（最高风险）

### 5.1 直接回答用户核心问题 2

> **问题**：Service 已 ACTIVE、Executor 还没有，Service 为什么仍然可以 `IS_SERVING=true`？

**回答**：因为 R3.1 §18.5 把 P3 从"整个系统不放行"**重新定义**成了"未匹配配置的 Executor 不执行"，并把 `PEER_ACTIVE_CONFIRMED` 降为可选。这是安全目标的**降级**，不是 C8 的关闭。

### 5.2 三个命题必须分离（用户明确要求）

| 命题 | R3.1 方案 C 是否满足 | 依据 |
|---|---|---|
| ① Executor 不执行不匹配配置 | **满足** | §18.5：Executor `LOCAL_CONFIG_VALID=false`（旧实例 digest≠新 commit 摘要）→ `IS_SERVING=false`（`ARCH`） |
| ② Service 不接受不匹配配置请求 | **不满足** | §18.5 原文："Service 自身若 `IS_SERVING=true` 可接受请求，但请求需要 Executor 执行时会在 Executor 端 fail closed"（`ARCH`） |
| ③ 整个系统不产生不符合共同激活决定的业务结果 | **仅部分满足** | 需要 Executor 的路径被拒；但 Service 侧已产生副作用（授权、读取、`_get_entries_from`/`_require_entry_owner` 前的放行、`journal_service.py:306/346` `SRC`），§18.5 未定义"业务结果"是否含这些副作用（`UNKNOWN`） |

结论：①成立 ≠ ②成立 ≠ ③成立。R3.1 用①替代②③，**没有**兑现 R3 §7.6 原文："单边 ACTIVE 不放行：任一端非 ACTIVE 或两端 commit 不一致，`is_serving=false`，系统进入 `RECOVERY_REQUIRED`，拒绝新请求。" R3.1 第一部分保留了这句话，第二部分 §18.5 却允许 Service 单边放行 —— **R3.1 文档内部自相矛盾**（`ARCH`）。

### 5.3 `PEER_ACTIVE_CONFIRMED` 矛盾

- §18.2 状态表：`IS_SERVING` 的数据来源写"上述全部为真"，即六个状态（含 `PEER_ACTIVE_CONFIRMED`）**全部必需**。
- §18.4：推荐方案 C，"不把跨端确认做成放行的必需瞬时依赖"。
- §18.5 最终公式：`… AND LOCAL_ACTIVE [AND PEER_ACTIVE_CONFIRMED]` —— 方括号标注"仅端到端原子性语义需要时；租约增强"，即**可选**。
- 裁决：同一文档对 `IS_SERVING` 给出两个互斥定义。按推荐的默认方案 C，`PEER_ACTIVE_CONFIRMED=false` 也能放行 → P3 "单边 ACTIVE 不放行" 在默认配置下**被放弃**（`ARCH`）。§24 把 C8 标"已关闭"不成立。

### 5.4 租约增强依赖未定义的可信材料（关联 C10）

§18.4 租约契约要求"对端进程用其受保护私钥签发（公钥在双向信任根中）"。但：
- §5.2 信任根最小字段仅为 `schema, deployment_id, min_base_version, key_id -> {public_key_b64, state, not_before?, not_after?}` —— **只有清单签名公钥**；
- 全文**未定义**"双向信任根"、Service 通道私钥、Executor 通道私钥及其安装/保护/轮换；
- §20 #4 却写"可伪造 READY/租约（若持有 Service 通道私钥）"—— 该私钥在规范中不存在定义（`ARCH` / `UNKNOWN`）。

后果：唯一能强制 P3 的租约增强路径**无法从规范实现**；默认方案 C 又放弃 P3。因此 P3 当前**没有任何可执行的实现路径**。

### 5.5 八种并发/崩溃场景（两入口分别判定）

| # | 场景 | Service 入口 | Executor 入口 | 业务副作用 |
|---|---|---|---|---|
| 1 | Service 新 v2、Executor 旧 v1 | `IS_SERVING=true`，**接受** | `LOCAL_CONFIG_VALID=false`，拒绝 | Service 侧授权/读取已发生（违反 P3） |
| 2 | Executor 新 v2、Service 旧 v1 | `IS_SERVING=false`，拒绝 | 按 §18.5 自身一致可能为 true | Executor 单端放行；Service 拒绝授权 |
| 3 | Service 进程崩溃 | —— | 方案 C 下存活端仍 `IS_SERVING=true` | 需 Service 的请求 fail closed；否则旧实例继续服务（`UNKNOWN`） |
| 4 | Executor 进程崩溃 | `IS_SERVING=true`，**接受** | —— | Service 侧副作用已发生，执行端失败（违反 P3） |
| 5 | Peer 确认刚通过后立即崩溃（方案 B） | 新鲜窗口内仍放行 | 已崩溃 | 确认窗口 = TOCTOU；Service 副作用已落地 |
| 6 | 配置更新中并发请求 | 入口判定用 v2，激活中途切 v3 | §18.3 快照保证在途请求仍用 v2 | 激活后仍有 v2 结果产生；无 drain 机制（`UNKNOWN`） |
| 7 | 激活已提交但一端未加载 | Service 已载 v2 → 同场景1 | Executor 未载 → 拒绝 | 同场景1 |
| 8 | 新旧进程短暂并存 | 旧进程若只在入口查内存缓存 commit，可能仍 `IS_SERVING=true` | 同左 | §18.5 "旧实例不放行"要求重读当前 commit，未定义触发点（`UNKNOWN`） |

---

## 6. C9 独立裁决：R1-r 有效，但 AccessCheck 语义标注错误 —— `CONDITIONALLY_SUPPORTED`（中风险）

### 6.1 已闭合部分（`VALID`）

§19.2 R1-r 要求 `must_read_sids`（含当前 Executor SID）的 allow 掩码**覆盖 `READ_BITS`**，与 R1-w（Write 肯定性）独立。因此 write-only ADMIN 即使有合法 Write ACE 也**不能**满足 Executor 的 Read 要求。用户初步报告中的 false-positive **确已关闭**（`ARCH`，对照源码 `dacl_problems:274-320` 规则 1 的"至少一个非零 allow ACE"旧语义）。

### 6.2 未闭合部分

1. **§19.4 "DENY 优先于 ALLOW = Windows AccessCheck 语义"表述错误**（`SRC` + `ARCH`）。Windows 实际算法（MS-DTYP 2.5.3.2）按 ACE 顺序求值：`ALLOW`  cleared `RemainingAccess` 后，后续 `DENY` 若与剩余位无交集则**不拒绝**。因此"先收集全部 DENY、命中即拒绝"是**拒绝占优的保守形状模型**，仅在**canonical ordering（DENY ACE 全部在 ALLOW ACE 之前）**下与 AccessCheck 等价。§19.4 要求 PROTECTED_DACL 但**未要求 ACE canonical ordering**。
2. **`DaclView` 无法验证顺序**（`SRC`）：`journal_fileacl.py:149-163` 把同 SID 的 ACE 合并为 OR 掩码，明确"不保留 ACE 顺序"。因此 L1 无法判断 DACL 是否 canonical，也无法实现真正的"按 AccessCheck 顺序求值"。§19.4 声称的"有效权限按 Windows AccessCheck 语义"在当前数据结构下**不可实现**。
3. **三层边界诚实保留**：§19.5 明确 L2（真实 AccessCheck）与 L3（真实账户访问）为 `UNKNOWN`。这一处理**正确**，不夸大（`ARCH`）。
4. `DELETE_CHILD`/`WRITE_DAC`/`WRITE_OWNER`/NULL DACL/空 DACL/继承/PROTECTED/Owner/父目录链/reparse point 在 §19.4 有逐项规则（`DESIGN_REQUIRED`），方向正确但均为**设计契约**，当前源码 `dacl_problems` 未实现（`TODO`）。

### 6.3 C9 结论

不得把整个 C9 判为完全通过或完全失败：R1-r 的 write-only 误判**已关闭**；§19.4 的 AccessCheck 等价性**未建立**（需补 canonical ordering 强制 + 顺序保持的 DACL 视图）；L2/L3 保持 `UNKNOWN` 是正确的。冻结前须更正 §19.4 表述并明确"形状模型 ≠ AccessCheck"。

---

## 7. C10 独立裁决：主体分离有进展，但遗漏关键信任主体 —— `DESIGN_REQUIRED`（中风险）

### 7.1 已闭合部分

§20.1/§20.2 正确分离：ADMIN ≠ Administrators（#5 vs #7）、Service 失陷单列（#4）、TPM/远程不可用归为能力限制（#10/#11）。这些优于 R3 §2.2 的 7 类混同（`ARCH`）。

### 7.2 缺口

1. **Service/Executor 通道签名密钥未定义**（关联 §5.4）：§20 #4 与 §18.4 假设存在"Service 通道私钥""双向信任根""对端受保护私钥"，但 §5.2 信任根字段中**没有**这些密钥，全文无生成/安装/保护/轮换规则。这是未定义的可信材料（`UNKNOWN`）。
2. **激活主体 `decided_by` 未进矩阵**：§7.2 commit record 有 `decided_by`（激活主体）并签名，但 §20 的 11 类没有"激活主体失陷"。若激活主体密钥与 ADMIN 清单签名密钥不同，则是**未建模的信任主体**，可签 commit record（`ARCH`）。
3. **外部单调/审计主体未进矩阵**：§22.1 时序6 提到"带外核对/审计记录"，§6.4 提到远程独立单调服务，但 §20 矩阵没有对应主体及其失陷边界。
4. **Service 失陷在方案 C 下的实际影响未收敛**：§20 #4 一边说"方案 C 下不依赖 peer 布尔"，一边说"可伪造 READY（冲击 P3）"。§7.3 条件 2 要求"两端 READY 报告经认证"，若认证依赖未定义的 Service 通道密钥，则 Service 失陷可伪造一端 READY，推动 §7.3 通过并提前提交 —— 虽因 §7.3.1 重验摘要而不能替换配置，但可造成"未真正 VERIFY 的一端被当作 READY"（`ARCH` / `UNKNOWN`）。
5. 11 行矩阵**不等于**完整威胁模型；上述四类主体/材料缺失说明模型未穷尽。

---

## 8. 安全性质总表（P1–P6）

| 性质 | 裁决 | R3.1 依据 | 反例 / 固定源码证据 |
|---|---|---|---|
| **P1** 已提交版本不可回退 | `NOT_ESTABLISHED` | §17.2 / §17.4 / §24 | C7-A-S3 删最高记录即降 min；C7-B-时序C 服务 v2 后掉电回退 v1；§17.4 自承 `UNKNOWN` |
| **P2** 每个实际使用实例绑定同一激活决定 | `CONDITIONALLY_SUPPORTED` | §18.2 / §18.3 / §18.5 | 方案 C + 不可变快照在**单进程内**成立；但 commit 身份本身受 C7-A 循环影响，且 §5.4 通道密钥未定义 |
| **P3** 单边 ACTIVE 不放行 | `NOT_ESTABLISHED` | §7.6（第一部分）vs §18.2/§18.5（第二部分） | §18.5 明确 Service 单边 `IS_SERVING=true`；`PEER_ACTIVE_CONFIRMED` 可选；租约路径依赖未定义密钥 |
| **P4** 激活决定不可重放 | `CONDITIONALLY_SUPPORTED` | §7.2 / §17.4 | `activation_id` 单调 + 重复检测成立；但删最高记录后可无检测地复用旧 id（C7-A-S3） |
| **P5** 未知密钥/版本 fail closed | `PROVED_BY_PROTOCOL` | §5.3 / §17.2 / §17.4 | 设计层明确"未知 key/验签失败/解析异常 → fail closed"；实现仍 `TODO`（`SRC`：基线无信任根/清单） |
| **P6** 恢复不重放历史业务请求 | `NOT_ESTABLISHED` | §18.5 / §22.2 | C7-B-时序C：v2 副作用 E1 后回退 v1；规范无幂等/去重机制，§22.2 的"否"无机制支撑 |

> `PROVED_BY_PROTOCOL` 仅表示设计层推导成立，**不**代表形式化验证或实现正确性。

---

## 9. 至少 10 个独立故障时序（反例驱动）

| # | 触发条件 | 检测 | 门控 | 恢复 | 允许回退 | 重复业务请求 |
|---|---|---|---|---|---|---|
| F1 | commit `.tmp` 部分写入崩溃 | 临时路径可见 | v1 继续 | 清理重试 | 否 | 否 |
| F2 | 原子替换后、激活前掉电 | rename 持久性 `UNKNOWN` | 验签通过→v2，否则→v1 | 重试 | 否 | 否 |
| F3 | **v2 已服务后掉电、commit 丢失** | **无本地检测** | 回退 v1，`IS_SERVING=true` | 带外 | **是** | **是（E1）** |
| F4 | commit 有效、intent log 丢失 | §17.2/§17.4 无规则 | v2 正常 | —— | 否 | 否；暴露 intent log 非判据 |
| F5 | `c_2` 损坏，`c_1/c_3` 完好 | §17.2 收 `c_3`，§17.4 停机 | **互斥未定义** | —— | 未定义 | 未定义 |
| F6 | 删除最高记录 `c_3` | 本机不可检测（§17.4 `UNKNOWN`） | v2 被接受 | 带外 | **是** | 否，但 P1 破 |
| F7 | Service 新、Executor 旧 | Executor digest 不符 | **Service 放行** | Executor 向前 | 否 | Service 侧副作用 |
| F8 | Peer 确认通过后立即崩溃 | 租约窗口内不可检 | Service 放行 | 窗口到期 | 否 | Service 侧副作用 |
| F9 | 激活中并发请求 | 入口判定与切换间无锁 | 在途用 v2，系统已 v3 | 无 drain | 否 | v2 结果晚于激活 |
| F10 | 整机快照恢复 | **方案 A 不可检测**（§22.1） | 本地视 v1 有效 | 带外/方案 C·D | 是（新鲜性失效） | 否，但签名仍真 |
| F11 | `c_1,c_3` 存在、`c_2` 从未存在 | §17.2 单调未复用→通过；§17.4 跳号→拒绝 | **互斥未定义** | —— | 未定义 | 未定义 |
| F12 | ADMIN 误配超高 `min_base` | §17.5 `ANCHOR_INCONSISTENT` | `RECOVERY_REQUIRED` | ADMIN 双人复核 | 否（永久卡死） | 否 |

---

## 10. 冻结前置条件（R3.2 必须闭合）

**阻断冻结的高风险项（必须解决）**

1. **C7-A**：写出可执行的 `COMMITTED(c)` 判定算法 —— 按 `activation_id` 排序的前序逐条迭代、前序状态定义、版本单调与 id 连续的关系、重复 id / 跳号 / 分叉判定、正常清理 vs 恶意删除的可区分性（或明确声明不可区分并设 `RECOVERY_REQUIRED`）；消除 §17.2 与 §17.4 的互斥。
2. **C7-B**：给出"首次服务前必须完成强提交确认"的协议，或明确引入**外部单调见证/可靠持久化提交机制**；规定 intent log 在恢复判据中的角色（要么纳入判据并能触发 `RECOVERY_REQUIRED`，要么删除并承认场景 C 不可检测）；修正"掉电只是可用性事件"的不成立表述。
3. **C8**：明确选择一个 P3 语义 —— (a) 恢复 R3 §7.6 的"两端全 ACTIVE 才放行"，并定义 Service/Executor 通道密钥与双向信任根、使租约增强成为**默认必需**；或 (b) 正式修改 P3 定义与论文主张为"仅执行端单边不放行"，并承认 Service 侧副作用与场景 F3/F7/F8。禁止让 §18.2（全部必需）与 §18.5（可选）并存。

**中风险项（须修复后冻结）**

4. **C9**：更正 §19.4 "DENY 优先 = AccessCheck 语义"表述；强制 ACE canonical ordering 或改用顺序保持的 DACL 视图；维持 L2/L3 `UNKNOWN`。
5. **C10**：补齐 §5.2 信任根中的 Service/Executor 通道公钥、双向信任根、激活主体 `decided_by` 密钥、外部单调/审计主体及其失陷边界。

**可以冻结的部分**：§21 源码引用修正（`canonical_json_bytes:13`/`digest:30`/`verify_signature:80`）、§22.1 时序6 外部依赖标注、§19.2 R1-r write-only 假阳性修复、§20 ADMIN/Administrators/TPM 分离原则、§5.3 P5 fail-closed 设计意图。

**必须等待实测**：T-01–T-18 全部 `UNKNOWN`，尤其 T-17（commit 持久性）、T-18（TOCTOU）；不得作为实现依据。

---

## 11. 最终裁决

# `REJECTED`

**理由**（不以文档完整、章节齐全、内部自检通过作为批准理由）：

- 用户点名的两个最高风险问题 **C7-B 与 C8 均被反例击穿**：前者存在"服务过 v2 → 掉电 → 接受 v1"且本地无法检测的路径；后者在默认方案 C 下明确允许 Service 单边 `IS_SERVING=true`，事实上**放弃**了 R3 §7.6 与 P3 的原始安全目标，并存在 §18.2 与 §18.5 的互斥定义。
- C7-A 的 `COMMITTED(c)` 是自指不动点且 §17.2/§17.4 谓词集互斥，缺少可执行判定算法。
- §24 把 C7/C8 标为"已关闭"与上述反例不符，属于内部自检抬高结论，不作为批准依据。
- C9/C10 有实质进展但存在未闭合缺口（AccessCheck 语义标注、通道密钥/激活主体未定义）。

本裁决**不**否定 R3.1 的整体方向（提交点先于 ACTIVE、不可变快照、攻击主体分离等方向正确），而是否决"当前版本已达到可冻结设计"的结论。需 **R3.2 定向修订**并按第 10 节逐项闭合后重新审查。

**边界声明**：本轮未修改 R3/R3.1、未改源码、未运行测试、未解除 H1′/H2 `DESIGN_HOLD`、未进入生产装配、未进入 R-B/R-C、未宣称生产安全。全部设计推论标 `ARCH`，未实现能力标 `TODO`，未知 Windows 行为标 `UNKNOWN`。

---

## 12. 后续建议（R3.2 最小输入）

1. **先定 P3 语义**再改协议：二选一并全文统一（§7.6、§18.2、§18.5、§24、P3 表）。若选 (a)，必须把 Service/Executor 通道密钥与双向信任根纳入 §5.2 并作为默认放行条件。
2. **提交判据重写**：用"独立单调锚点 + 前序可验证记录序列"替代"从 committed_records 派生 min"的自指定义；明确"首次服务前确认"与"重启恢复确认"是同一套判据，消除"服务过但未提交"状态。
3. **场景 C 专项**：给出可验证的持久化提交机制（外部单调或可靠 flush 协议），或显式承认不可检测并把 P1/P6 降级为条件性质，不得两者兼得。
4. **证据纪律**：冻结前所有 `UNKNOWN`/`TODO` 保持；T-17/T-18 未实测前不得宣称可落地。
5. 本轮仅新增本审查报告；R3.2 应作为独立任务包发起，不在本阶段合并修订。
