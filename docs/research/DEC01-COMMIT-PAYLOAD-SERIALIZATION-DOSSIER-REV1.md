# P2.5.1-R5.1.8 — DEC01 COMMIT Payload Serialization Decision Dossier（REV1，独立审查小范围修订）

> 本 Dossier 是 **DEC01 协议决议材料**，不是实现任务，也不是正式规范修订。
> 本 REV1 以 `21fb834cdc092aa3eebb9be3d92362c722cf6664` 为直接父提交，保留原 DEC01 Dossier 不覆盖；仅修复独立审查发现的三项一致性问题（§7.6 步骤分类、`revocation_epoch` canonical 表示、字段计数精确化），见 §17 修订记录。
> 目标状态：`DEC01_DOSSIER_REV1_READY_FOR_INDEPENDENT_REVIEW`。**不代表 DEC01 已批准或冻结**；不进入 DEC02 / DEC03 / B6-C。
> 唯一规范证据源为固定提交 `da09731f45790ba15b53268ab7c41e8c9c51ff8f`；设计输入为父提交中的 DEC04 Dossier REV2 与原 DEC01 Dossier。
>
> 标注纪律：`VERIFIED` = 固定提交原文或远端已核验 ref 可直接核验；`REPORTED` = Workbuddy 本地检查/工作树实读结果；`PROPOSED` = 本 Dossier 提出的方案或建议；`BLOCKED` = 仍未裁决。
> **不得把 `PROPOSED` 读作 `VERIFIED`；本 Dossier 的任何推荐方案在独立审查和协议负责人共同决议前均不生效。**

---

## 1. 固定基线与证据清单

```text
[REPORTED] 发布仓：D:/Research/_publish/online-agent-budget-lab
[REPORTED] origin：https://github.com/kaikai-cao/online-agent-budget-lab.git
[VERIFIED] 固定 parent：e807b96acb0b1a00fefc9071a864aef7c734db1e（cat-file -t = commit）
[REPORTED] parent tree：9e91868820f1b7a5b3194b531f079cdc73aba5df（与任务包给定值一致）
[VERIFIED] 规范证据提交：da09731f45790ba15b53268ab7c41e8c9c51ff8f（cat-file -t = commit，tree=e74f1f92...）
[REPORTED] parent 中 DEC04 REV2：docs/research/DEC04-PROTOCOL-DECISION-DOSSIER-REV2.md，blob=6e89886f8e1b335fa4f34e2fafb86465931c1149
[VERIFIED] 远端来源分支 p2-5-1-r5-1-8-dec04-dossier-rev2 HEAD = e807b96...（GitHub API 读取）
[VERIFIED] 目标远端分支 p2-5-1-r5-1-8-dec01-payload-dossier = 404（不存在）
[REPORTED] 目标本地分支与目标 worktree 路径事先均不存在；发布仓 clean
[REPORTED] 唯一既有 dirty 为历史 locked worktree b1-1；未触碰；AUTO_MERGE.lock 仅记录，未触碰
```

Phase 0 八项门禁全部 PASS。隔离分支 `p2-5-1-r5-1-8-dec01-payload-dossier`，worktree `D:/Research/online-agent-budget-lab-dec01-payload-dossier`，HEAD/tree/parent 精确匹配 parent。

### 1.1 规范证据清单（均为固定提交实读）

| 文档 | 本 Dossier 引用的关键位置 | 性质 |
|---|---|---|
| R3.2.4 | §4.1.1:130–148（COMMIT payload 字段表）；§4.1.2:152–161；§4.3.1:271–284（旧 step 7）；§5.1:336–347；§5.3:368–382；§5.4:384–394；§5.5:396–400；§12.2:762–803；§12.3:805–817 | `VERIFIED`，含已被后续版本替代的旧表述 |
| R3.2.5 | §7.1:304（旧 step 7 作废）；§7.4:348（"COMMIT payload 中的派生值"）；§7.5:354–357 | `VERIFIED` |
| R3.2.6 | §7.1:340；§7.2:342–363；§7.3:365–382；§7.4:384–394；§7.6:414–422；§7.7:424–429；§10.1:629–635；§11.1:650–657；§11.2:659–673；§12:682–689 | `VERIFIED`，H4 权威表述 |
| R3.2.7 | §7.6:493–501；§7.7:503–508；§10:733–737；§11:809–810 | `VERIFIED`，继承 |
| R3.2.8 | §7.6:519–527；§7.7:529–534；§10:821–825；§11:902–903 | `VERIFIED`，继承 |
| R3.2.9 | §6.2:227–230（Witness Receipt 12 字段，字段 10 为 digest）；§7.6:302–303；§7.7:305–306；§10:636–640；§11:672–673 | `VERIFIED`，继承 |
| R3.2.10 | §3.1:68–90（早期 `COMMIT_PRECHECK` 位置，已被 R1 顺序修复） | `VERIFIED` |
| R3.2.10-R1 | §1:18–31；§2:31–52；§4:74–101；§5:105–121 | `VERIFIED`，候选/最终判定分离 |
| DEC04 Dossier REV2 | §4:56–83；§4.1:85–98；§4.2:100–113；§5:115–156；§9–12:211–216；§13.2:241–255 | `VERIFIED`（parent 文件中实读）；已通过独立审查，作为设计输入，不重新打开 |

### 1.2 现有实现实读（parent worktree，只读）

| 文件 | 已实现 | 未实现 |
|---|---|---|
| `src/online_budget/iam_ccj.py`（`REPORTED`，471 行） | 物理帧解析 `parse_ccj_bytes()`：57B 帧头、`record_length = 193 + payload_length`、`MAX_RECORD_LEN = 1048576`、`commit_marker`、`payload_digest`/`record_digest` 链、sequence 连续性、前序 digest 链；`scan_commit_candidate()` 仅输出四态候选 | COMMIT payload decoder、语义字段解析、JD 解析、验签、最终有效性 |
| `src/online_budget/iam_ccj_writer_signature.py`（`REPORTED`，330 行） | `verify_ccj_writer_signatures()`：Trust Root 快照化 + Writer 外层签名 `DOMAIN_SIGNATURE || frame_body_without_signature` | payload schema、内层签名、任何 `CONFIG_LAYER_*` 输出 |
| `src/online_budget/iam_joint_decision.py`（`REPORTED`，649 行） | B6-B：16 字段 canonical TLV 编解码、`decode_joint_decision_v1()`、`compute_joint_decision_digest()`、`verify_joint_decision_v1()` 双验签、精确 Trust Root 解析 | COMMIT 绑定、`ACTIVATE` 策略、CCJ 解析；模块 docstring 明确不证明 COMMIT 绑定 |
| 全 `src/online_budget` 搜索（`REPORTED`） | 未发现 `commit_payload` / `decode_commit` 之类的 COMMIT payload decoder | **不得把现有物理帧 parser 描述成已实现 COMMIT payload decoder** |

---

## 2. 当前协议与实现状态

- `VERIFIED`：R3.2.6 §7.7:426 要求 COMMIT 携带完整 16 字段 JointDecision（含两签名）作为 payload 字段 `joint_decision`；"不得仅携带无法解析的 digest"。
- `VERIFIED`：R3.2.6 §7.1:340 明确 digest 不是签名、不是可验签对象；§7.6:419 禁止把 digest 交给验签函数。
- `VERIFIED`：R3.2.6 §7.6:414–422 共七个编号项：第 1–6 项为**六项操作性验证步骤**（顺序不得改变），第 7 项（`:422`）为**绑定闭合证明**，说明 digest、Decider 签名、Actor 确认签名与完整 JD 之间的绑定关系，不是额外的密码学验签操作；§7.4:393 规定 `key_id`/`decided_by` 仅作一致性守卫，公钥只由 `actor_key_id → actor_keys` 解析。
- `VERIFIED`：R3.2.6 §11.1:657 把 `joint_decision_digest` 列为派生、不计入持久化输入字段；§11.2:665 E3 顶层槽位为 `joint_decision`，槽位总数仍为 8/27/33，展开后 61。
- `VERIFIED`：R3.2.10-R1 §2:41 规定候选清点不得输出 `VALID_COMMIT_PRESENT`；§4:90–101 给出八项必要条件。
- `REPORTED`：DEC04 REV2 已把完整 JD 双签名、digest 派生、key 绑定三项结论固定为设计输入；其 §13.2 把 digest 的物理字段归属明确留给 DEC01。
- `BLOCKED`：DEC01（本 Dossier 待审）、DEC02、DEC03 均未裁决；B6-C 未启动；正式规范勘误未写入。

---

## 3. 未解决问题定义（DEC01 必须回答）

| 编号 | 问题 | 归属 | 状态 |
|---|---|---|---|
| DEC01-A | COMMIT payload 顶层组织方式；是否采用规范化字段序列；完整 JD 如何作为内嵌对象 | DEC01 | `PROPOSED`（本 Dossier） |
| DEC01-B | COMMIT 顶层字段模型：13 个逻辑字段槽位（12 必需 + 1 可选 `revocation_epoch`）的必需性、类型、权威来源、canonical 参与、交叉绑定；物理实例数由规范化后的可选字段表示决定 | DEC01 | `PROPOSED` |
| DEC01-C | 完整 JD 的内嵌方式：是否原样承载 `jd_full_bytes`、如何避免二次解释与字段替换 | DEC01 | `PROPOSED` |
| DEC01-D | `joint_decision_digest` 的物理/逻辑关系：是否独立编码、如何满足 §7.6 第 4 步 | DEC01 | `PROPOSED`，含与 R3.2.4 旧表的 `BLOCKED` 冲突 |
| DEC01-E | 与帧级 `payload_digest`/`record_digest`/Writer 签名的关系 | DEC01 | `PROPOSED` |
| DEC01-F | payload decoder 的安全失败语义 | DEC01 | `PROPOSED`（仅语义分类） |
| DEC02 | tag/length/value 物理编码、字节序、重复/乱序/未知底层规则 | 后续 | `BLOCKED` |
| DEC03 | `confirmed_record_digest`、外层 `witness_counter` 等镜像等式 | 后续 | `BLOCKED` |
| B6-C | COMMIT decoder / verifier / 最终有效性 | 后续 | `BLOCKED` |

---

## 4. 候选方案及对比矩阵

### 4.1 DEC01-A：顶层组织方式

| 判据 | 方案 A（推荐）：规范化有序字段序列 + 有界内嵌 JD | 方案 B：固定槽位结构（定长区 + 变长区 + 偏移表） | 方案 C：无序通用 TLV map（按 tag 索引） |
|---|---|---|---|
| 字段唯一性 | 字段顺序由规范固定，每个逻辑字段恰好一次；重复即 fail closed | 槽位固定，重复靠写入端纪律；需额外检查防止覆盖 | 需先定义排序规则，否则同一集合有多种编码 |
| 字段类型 | 每字段按 R3.2.4 §4.1.1 类型独立编码 | 定长区类型明确，变长区仍需长度边界 | 类型靠 value 解析，语义弱 |
| 完整 JD 承载 | `jd_full_bytes` 作为一个有界内嵌字段值，边界由顶层给出 | 作为变长区一项，需偏移表支持 | 可作为一项 value，但需定义嵌套边界 |
| canonical bytes | 由字段顺序 + 每字段唯一编码确定；与 R3.2.4 §5.1 单向链直接兼容 | 也可确定，但偏移表本身需 canonical 规则 | 需新增排序 canonical 规则，等于提前进入 DEC02 |
| 扩展字段 | v1 不设扩展字段；未知字段 fail closed（§4.1.1:148）；未来扩展需新 payload 版本 + 新域常量（§5.3:380） | 扩展需改结构版本 | 表面易扩展，但会改变 canonical 规则 |
| 向后兼容 | 与 R3.2.4 §4.1.1 字段语义一致；只替换 JD 相关模型；不改变帧头/签名 | 需重新定义字段偏移，偏离既有字段表 | 偏离既有字段表 |
| 解析器复杂度 | 中等：顺序状态机 + 一次有界嵌套解析 | 低上限但偏移表校验复杂 | 高：需重复/乱序/未知全套规则 |
| 与 CCJ 帧兼容 | payload 仍是一段 `payload_bytes`，`record_length = 193 + payload_length` 不变 | 同 | 同 |

`PROPOSED` 推荐 **方案 A**：以"规范化的顶层字段序列（逻辑上的 tag/value 组织）+ 完整 JD 作为唯一有界内嵌对象"作为 payload 模型。**不冻结** tag 物理宽度、length 前缀宽度、字节序或最终二进制 fixture，这些属于 DEC02（`BLOCKED`）。方案 B/C 不推荐：B 需要额外偏移 canonical 规则且偏离字段表；C 会把 DEC02 的排序/重复规则提前引入 DEC01。

### 4.2 DEC01-D：digest 物理/逻辑关系候选

| 方案 | 与 §7.6 第 4 步的关系 | 与 §7.7 完整 JD 的关系 | 第二权威来源风险 | 声明值与真实 JD 不一致风险 | 结论 |
|---|---|---|---|---|---|
| D1：COMMIT 独立编码一个 digest 字段并作为权威输入 | 表面上提供"COMMIT payload 中的值"，但仍必须验完整 JD 双签名并重算 | 与 §7.7 不冲突（若同时带 JD） | **存在**：两个输入源需冲突解决规则，R3.2.6 未定义 | **存在**：需额外定义声明值/重算值不等时的处置 | `PROPOSED` 拒绝 |
| D2：不独立编码；从 `COMMIT.payload.joint_decision` 重算逻辑比较值 | **保留比较**：比较对象就是"COMMIT payload 中的派生值"（R3.2.5 §7.4:348 原文字面）；比较不得省略 | 完全满足 §7.7:426 / §7.6:422 | 无：唯一权威对象是完整 JD | 无：不存在独立声明值 | `PROPOSED` 推荐 |
| D3：独立编码 digest，但明确为**非权威镜像**且必须与重算值逐字节相等 | 保留比较，但引入镜像等式 | 满足 | 需禁止其查找语义 | 需定义冲突处置，属 DEC03 镜像模型 | `BLOCKED`：不推荐在 DEC01 冻结；若协议负责人选择 D3，须先由 DEC03 冻结镜像语义并同步修订 R3.2.6 §11 槽位计数 |
| D0：只带 digest、不带完整 JD | 无法满足双签名验证 | 直接违反 §7.7:426 | — | — | 已被 DEC04 REV2 §6 拒绝，非候选 |

`PROPOSED` 推荐 **D2**。完整 JD 是 COMMIT 中唯一的决定对象；`joint_decision_digest` 是由该对象导出的逻辑比较值，不另设独立权威输入字段；COMMIT 侧绑定必须执行。

---

## 5. DEC01 决议逐项说明

### 5.1 DEC01-A 顶层组织（推荐方案 A）

- `PROPOSED`：COMMIT payload 采用规范化有序字段序列；字段顺序与 §6 字段模型一致；每一逻辑字段出现且仅出现一次。
- `PROPOSED`：完整 JD 作为**单个有界内嵌字段值**出现，顶层只提供边界与字段标识，不解释、不重编码其内部 TLV。
- `PROPOSED`：v1 不设扩展字段；未知字段出现即 fail closed，与 R3.2.4 §4.1.1:148 一致。
- `PROPOSED`：不冻结 tag/length 物理细节；不产出最终 payload 二进制 fixture。
- `VERIFIED` 约束：payload 必须能确定唯一 canonical bytes，否则 R3.2.4 §5.1:339–344 的 `payload_digest` 与 `record_digest` 无法确定性重算。

### 5.2 DEC01-B 顶层字段模型（完整表见 §6）

`PROPOSED`：COMMIT payload 的字段全集 = R3.2.4 §4.1.1 原有业务字段（保留其类型/约束/禁止规则）+ R3.2.6 §7.7 要求的 `joint_decision` 对象；旧的 `joint_decision_digest` 必需物理字段行按 §7.7/§11.1 替换为派生逻辑比较值（冲突处置见 §8.3）。

**重要边界**：`key_id` 与 `decided_by` 的 COMMIT payload 字段实例必须保留；按 DEC04 REV2 §4.1 三方绑定表，它们只有比较语义，没有查找语义；不得以 E2 检查通过替代 COMMIT 字段检查。

`sequence` 与 `epoch` 属于帧头/E2 层，不是 COMMIT payload 字段（R3.2.4 §4.1.1 未列；§5.5:398 帧头含 sequence）。本 Dossier 不改变这一点。

**REV1 补充决议：`revocation_epoch` 的 canonical 唯一表示**（解决原 Dossier"可选 + 缺省 0 + 唯一 canonical bytes"的内部歧义）：

- `VERIFIED` 原始语义：R3.2.4 §4.1.1:144 将 `revocation_epoch` 列为**可选 / uint64 BE / 缺省 0**，撤销起点语义见 §4.2:434 门控与 §7.4:394 撤销优先。规范未定义物理"缺失"与"显式 0"的 canonical 关系。
- 问题：若同时接受"字段缺失（语义 0）"与"字段显式编码为 0（语义 0）"两种物理形式，则同一逻辑状态产生两种 `payload_bytes`，违反 §5.1:120 的唯一 canonical bytes 约束，使 `payload_digest` / `record_digest`（§5.1:339–344）不唯一。
- `PROPOSED` 决议（DEC01-B 范围内，不推给 DEC02）：**唯一 canonical 表示 = 始终显式编码**——`revocation_epoch` 在 canonical payload 中恒以 8 字节 uint64 BE 出现；业务缺省时写 0。解码器对"缺失该字段"的 payload 一律 fail closed（视作 `MISSING_REQUIRED_FIELD`，具体错误码留给 DEC02），不接受"缺失 ≡ 0"的第二种等价物理形式。
- 兼容性：`VERIFIED` §4.1.1:144 的"可选/缺省 0"是**业务语义**（决定者可不提供撤销起点，语义为 0）；本决议把它规范化为唯一物理编码，**不改变业务含义**。旧版本若曾以"缺失"形式编码 0，其字节流将不再 canonical——但 `REPORTED` 当前无 COMMIT payload decoder、无既有 payload fixture（§1.2 / 风险 R-6），故不存在需迁移的已冻结 payload 格式；如协议负责人掌握历史 payload 样本，应在决议时显式确认兼容性影响。
- 一致性：本决议与 §5.1:116"每一逻辑字段出现且仅出现一次"、§6 字段表、§13 最终决议、风险表 R-8 保持一致；物理编码细节（tag/length/字节序）仍留 DEC02。

### 5.3 DEC01-C 完整 JD 内嵌

`PROPOSED` 方案：

1. 内嵌字段值 = B6-B `encode_joint_decision_v1()` 输出的完整 `jd_full_bytes`，即 R3.2.6 §7.3:375–377 的 canonical 字节串（字段 1–14 的 unsigned TLV + 字段 15 TLV + 字段 16 TLV）。
2. 顶层**不得**重新包装、重排、删减或重新编码 JD 内部 TLV；不得把两份签名拆成顶层字段。
3. 16 字段、顺序 1→16、长度前缀（`REPORTED`：B6-B 按 §7.3 采用 `u32be`，见 R3.2.6 §7.3:369；§7.2 表格中的 `uint16 BE` 表述差异见 §12 风险 R-3）、双签名、canonical 重编码一致性均由 B6-B 规则处理；COMMIT 层复用，不重新定义。
4. 交叉绑定读取的是**严格解析后**的 JD 字段（`decision_version`/`activation_id`/`activation_sequence`/`config_version`/三个配置摘要/`actor_id`/`actor_key_id`/`decider_id`/`decider_key_id`/`decision`），不是把整个对象当不透明串只比 digest；这与 DEC04 REV2 §4.2 内嵌 JD 行一致。
5. 防二次解释/字段替换：只允许一个 `joint_decision` 内嵌对象；重复的顶层 `joint_decision`、以 digest 冒充对象、在顶层另置同名 JD 字段实例，一律 fail closed。
6. 层级混淆防护：顶层 `key_id`/`decided_by` 与 JD 字段 11/12 名称不同、实例不同；公钥解析入口始终是 JD 字段 11 `actor_key_id` 与字段 13 `decider_key_id`（§7.4、§7.6 步骤 2–3）。

### 5.4 DEC01-D digest 逻辑/物理关系（核心决议）

`PROPOSED` 采用 D2。精确关系如下：

```text
权威物理对象：COMMIT.payload.joint_decision = jd_full_bytes
逻辑比较值：  d_commit = SHA256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)
              （jd_unsigned_bytes 为 jd_full_bytes 的字段 1–14 前缀）
比较对象：    Witness Receipt 字段 10（R3.2.9 §6.2:228）
              SERVING_ADMITTED.joint_decision_digest（R3.2.4 §4.1.3:171 / §12.2:799）
              COMMIT 侧：由 COMMIT.payload.joint_decision 重算得到的 d_commit
禁止：        对 digest 调用验签函数；以声明值替代重算值；自动择一
```

**对 R3.2.6 §7.6 第 4 步原文的正面解释**（不是绕过）：

- `VERIFIED` 原文 §7.6:419："重算 `joint_decision_digest` 并与 COMMIT payload、Witness Receipt 字段 10、SERVING_ADMITTED 引用逐字节比较"。
- `VERIFIED` 同一算法在 R3.2.5 §7.4:348 写作："与 **COMMIT payload 中的派生值**逐字节比较"；R3.2.5 §7.5:354 与 R3.2.6 §7.7:426 均称 digest 是完整 JD 的"不可变派生值"；§7.6:422 称"COMMIT 携带完整 `jd_full_bytes`"；§11.1:657 称 digest"不计入持久化输入字段"；§11.2:665 的 E3 槽位是 `joint_decision` 而非 digest。
- `PROPOSED` 解释：§7.6 第 4 步的"与 COMMIT payload 比较"指**与该 payload 内嵌完整 JD 重算出的派生摘要比较**。比较动作是规范强制的，不因物理字段是否独立编码而省略；该条并未规定 COMMIT payload 必须另存一个独立 digest 字段。D2 因此满足 §7.6 语义，而非删除 §7.6 约束。
- `BLOCKED` 残余冲突（不得强行宣布消除）：R3.2.4 §4.1.1:140 仍把 `joint_decision_digest` 列为 COMMIT payload 必需 raw SHA-256 字段，§12.2:793 / §12.3:811 仍把 E3 槽位列为 digest；R3.2.6 §11.1/§11.2 在其 H4 修订范围内改变该槽位。D2 与 R3.2.6 一致，但与 R3.2.4 旧表**字面冲突**；正式勘误由规范维护者负责，本 Dossier 只记录冲突与建议替换关系（§8.3），不擅自改写规范。

### 5.5 DEC01-E 与帧级摘要/签名的关系

`VERIFIED` 链（R3.2.4 §5.1:338–345，R3.2.6 §10.1:629–635）：

```text
canonical payload bytes
  → payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)          DOMAIN_PAYLOAD = IAM2-PAYLOAD-v1\0（16B）
  → record_core    = header_bytes || payload_bytes || payload_digest || commit_marker
  → record_digest  = SHA256(DOMAIN_RECORD || record_core)             DOMAIN_RECORD  = IAM2-RECORD-v1\0
  → signature      = Ed25519(writer_sk, DOMAIN_SIGNATURE || record_digest)
  → physical_frame = record_core || record_digest || signature
```

`PROPOSED` 边界：DEC01 只规定 payload 的**逻辑字段模型与唯一 canonical 组织方式**，不改变上述任何域常量字节、摘要输入、签名输入、`commit_marker`（`CMT\0END!`，8B）、57B 帧头、`record_length = 193 + payload_length`、`MAX_RECORD_LEN = 1048576`。任何 payload 变化都必须产生唯一 canonical payload bytes；DEC02 的物理规则不得引入同一逻辑 COMMIT 的多种合法编码。

### 5.6 DEC01-F 安全失败语义（仅语义分类，不冻结编码错误码）

| 情况 | 预期处理 | 依据/标注 |
|---|---|---|
| 必需字段缺失 | fail closed；不默认补值、不填 0 | `VERIFIED` R3.2.4 §4.3.1:275 |
| `revocation_epoch` 字段缺失（REV1 补充） | fail closed；不接受"缺失 ≡ 0"的第二物理形式，因为 REV1 已把唯一 canonical 表示定为"始终显式编码 uint64 BE" | `PROPOSED` §5.2 REV1 补充决议；此处"不填 0"与 §5.2"缺省编码 0"并不矛盾：前者禁止解码器对**物理缺失**补值，后者规定编码器对**逻辑缺省**写出唯一规范字节 |
| 未知字段 | fail closed | `VERIFIED` §4.1.1:148；R3.2.6 §7.3:381 `UNKNOWN_JOINT_DECISION_FIELD` |
| 重复字段（顶层或内嵌 JD） | fail closed；不得择一 | `PROPOSED`；DEC04 REV2 §4.2/§8 |
| 类型不符（整数/摘要/字符串/枚举） | fail closed；按字段类型精确判定，禁止隐式转换 | `VERIFIED` §4.3.1:277；DEC04 REV2 §4.2 |
| 字符串非法（非 UTF-8、NUL、空、超长） | fail closed | `VERIFIED` R3.2.6 §7.2:347–358、§7.3:381 |
| 摘要长度不符（非 32B） | fail closed | `VERIFIED` §4.1.1:137–140；§7.3:381 |
| 内嵌 JD 缺字段/乱序/非 canonical | fail closed | `VERIFIED` §7.3:381；`REPORTED` B6-B `decode_joint_decision_v1()` 严格解析 + 重编码一致性 |
| 内嵌 JD 双签名失败 | fail closed；分别验签，不用 digest 替代 | `VERIFIED` §7.6:417–418、§7.6:419 |
| COMMIT 与 JD/E2 字段绑定不一致 | fail closed；`key_id`/`decided_by` 守卫 + 三元组/配置摘要 + digest 比较 | `VERIFIED` §7.4:393、§7.6:419–420；DEC04 REV2 §4.1 |
| payload 截断 / 长度不一致 | fail closed | `VERIFIED` §5.5:400；`REPORTED` `parse_ccj_bytes()` 已做帧级检查 |
| payload 超过帧长上限 | fail closed | `VERIFIED` §5.4:386–394、§5.5:398–400 |
| 具体错误码名称、TLV 长度前缀/字节序、底层编码错误分类 | 留给 DEC02 / B6-C | `BLOCKED`；本 Dossier 不冻结 |

---

## 6. 完整 COMMIT payload 字段模型（`PROPOSED`）

图例：`P`=原始持久化字段实例；`D`=从完整 JD 派生的逻辑值；`M`=一致性守卫；`禁止`=不得出现在 COMMIT payload。

| 字段 | 类别 | 类型/约束 | 权威来源 | 参与 payload canonical bytes | 交叉绑定 |
|---|---|---|---|---|---|
| `activation_id` | `P` 必需 | opaque UTF-8，1–128B 非空；仅 `==` 比较 | 激活主体/决定文档（§4.1.1:134） | 是 | 与 JD 字段 3、E2 实例精确相等 |
| `activation_sequence` | `P` 必需 | uint64 BE，严格 > 前序最大值（§4.1.1:135） | 激活主体/决定文档 | 是 | 与 JD 字段 4、E2 实例相等；阶段 6 单调 |
| `config_version` | `P` 必需 | uint64 BE，≥ `min_base`（§4.1.1:136） | ADMIN 清单 | 是 | 与 JD 字段 5、E2 实例相等 |
| `service_config_digest` | `P` 必需 | raw SHA-256 32B（§4.1.1:137） | 清单签名 | 是 | JD 字段 6；`config_content_identity` 逐项相等 |
| `executor_config_digest` | `P` 必需 | raw SHA-256（§4.1.1:138） | 清单签名 | 是 | JD 字段 7；同上 |
| `manifest_digest` | `P` 必需 | raw SHA-256（§4.1.1:139） | 清单签名 | 是 | JD 字段 8；同上 |
| `joint_decision` | `P` 必需（唯一决定对象） | 完整 16 字段 canonical `jd_full_bytes`（§7.7:426；§7.3:375–377） | Decider + Actor 双签名产生的对象，经 B6-B 验证 | 是（作为有界内嵌值） | 严格解析 + 双验签后读取字段参与 §7.6 步骤 3–5 绑定 |
| `decided_by` | `P` 必需，`M` 守卫 | string（§4.1.1:141） | 决定文档 | 是 | 与 JD 字段 12 `decider_id`、E2 实例比较；主体身份以验签成功映射为准 |
| `key_id` | `P` 必需，`M` 守卫 | string，信任根已知 key（§4.1.1:142） | ADMIN/决定文档 | 是 | 与 JD 字段 11 `actor_key_id`、E2 实例比较；**不用于查公钥** |
| `not_before` | `P` 必需 | int64 BE Unix 秒；`not_before < expiry`（§4.1.1:143） | 决定者 | 是 | 与 E2 实例相等；有效期门控 |
| `expiry` | `P` 必需 | int64 BE Unix 秒（§4.1.1:143） | 决定者 | 是 | 同上 |
| `revocation_epoch` | `P`；业务语义可选（缺省 0，§4.1.1:144），canonical 物理表示**始终编码**（缺省写 uint64 BE 0） | uint64 BE（§4.1.1:144） | ADMIN/决定者 | 是（始终） | 撤销优先 §7.4:394；"缺失"与"显式 0"不得同时作为合法形式（§5.2 REV1 补充） |
| `durability_level` | `P` 必需 | uint8 enum 0–4 = D-P0..D-P4（§4.1.1:145） | 激活主体声明 | 是 | **非持久性证明**（§5.5:398） |
| `joint_decision_digest` | `D` 逻辑比较值；`PROPOSED` 不独立物理编码 | 32B；`SHA256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)` | 从 `COMMIT.payload.joint_decision` 重算 | 否（无独立字段）；其输入 `jd_unsigned_bytes` 作为内嵌 JD 前缀间接在 payload 中 | 必须与 Witness 字段 10、SERVING_ADMITTED 引用按原始字节比较；不验签 |
| `external_witness_id` / `witness_counter` / `witness_receipt` / `confirmed_record_digest` | 禁止 | —（§4.1.1:146） | 属 WITNESS_ACK | 否 | `BLOCKED`：镜像等式属 DEC03 |
| `served_state` / `first_side_effect_guard` / `serving_state` | 禁止 | —（§4.1.1:147） | 派生状态 | 否 | — |
| `commit_record_digest` | 禁止（自引用） | —（§5.1:347 规定帧不得在自身 payload 引用自身 `record_digest`） | 帧计算 | 否 | 被 Witness/事件引用，非 COMMIT payload 字段 |
| 未知字段 | 禁止 | —（§4.1.1:148） | — | 否 | fail closed |

**字段计数说明（REV1 精确化）**：`PROPOSED` 模型下 COMMIT payload 顶层为 **13 个逻辑字段槽位**——其中 **12 个必需字段**（`activation_id`、`activation_sequence`、`config_version`、三个配置摘要、`joint_decision`、`decided_by`、`key_id`、`not_before`、`expiry`、`durability_level`）+ **1 个可选字段** `revocation_epoch`（业务语义可选、缺省 0，见 §5.2 REV1 补充）。`joint_decision` 自身即唯一的内嵌 JD 对象，不再重复计数。

**物理字段实例数量**：由规范化后的可选字段表示决定。按 REV1 决议，唯一 canonical 表示要求 `revocation_epoch` 始终显式编码（缺省写 0），故实际物理字段实例恒为 **13 个**；这一"始终编码"的物理规则是 `PROPOSED` 的 DEC01 决议，不等同于"使该字段业务上变为必需"——业务语义仍为可选、缺省 0（`VERIFIED` R3.2.4 §4.1.1:144）。`joint_decision_digest` 不作为独立物理字段，因而与 R3.2.6 §11.1:657 / §11.2:665 的槽位口径一致。`epoch`/`sequence` 不在 payload 内。正式计数口径仍需规范勘误（`BLOCKED`）。

---

## 7. 完整 JD 内嵌方案（DEC01-C 汇总）

```text
COMMIT.payload
  ├─ activation_id ... durability_level        # R3.2.4 §4.1.1 业务字段实例，逐字段唯一
  └─ joint_decision = jd_full_bytes            # 唯一有界内嵌对象，原样承载
        ├─ TLV 1..14  = jd_unsigned_bytes      # 摘要与决定者签名的输入
        ├─ TLV 15     = activation_confirmation_signature（64B）
        └─ TLV 16     = decision_signature（64B）
```

- `VERIFIED`：`jd_full_bytes` 不作任何签名输入（R3.2.6 §7.3:382）；`activation_confirmation_signature` 覆盖 `jd_unsigned_bytes` + 字段 16 TLV + `decision_signature`（§7.3:373–374）。
- `PROPOSED`：内嵌边界只由 COMMIT 层给出；JD 内部字段顺序/长度/签名一律沿用 B6-B，不在 COMMIT 层复制实现。
- `PROPOSED`：解析顺序必须能支持 R3.2.6 §7.6 第 1–6 项操作性验证步骤（第 7 项为绑定闭合证明，不额外执行验签）：先解析并验 JD，再执行 COMMIT `key_id`/`decided_by` 守卫，再重算并比较 digest；第 3、4 项不得交换（DEC04 REV2 §5 第 10 点）。
- `PROPOSED`：COMMIT 层输出的是语义判定；最终 `VALID_COMMIT_PRESENT` 仍由 R3.2.10-R1 的最终判定给出。

---

## 8. digest 逻辑/物理关系汇总（DEC01-D）

1. `VERIFIED`：完整 JD 是 COMMIT 的决定对象（§7.7:426）；digest 是其派生摘要（§7.1:340、§11.1:657）。
2. `PROPOSED`：物理上仅编码完整 `joint_decision`；`joint_decision_digest` 由 `jd_unsigned_bytes` 重算，不另设独立权威输入字段（D2）。
3. `PROPOSED`：COMMIT 侧比较不可省略；比较对象是从 `COMMIT.payload.joint_decision` 重算的 32B 摘要，按完整原始字节与 Witness Receipt 字段 10、`SERVING_ADMITTED` 引用比较。
4. `PROPOSED`：不得对 digest 验签；不得把"派生值"写成"无需比较"；不得把"逻辑比较值"写成"已冻结的独立持久化字段"。
5. `BLOCKED`：R3.2.4 §4.1.1:140 / §12.2:793 / §12.3:811 旧表与新模型的字面冲突；正式勘误未发生。

### 8.1 建议的规范替换关系（仅记录，不修改规范）

| 被替代原文 | 新规则权威来源 | 保留的约束 | 需同步修订章节 |
|---|---|---|---|
| R3.2.4 §4.1.1:140 `joint_decision_digest` 必需 raw32 字段 | R3.2.6 §7.7:426 + §11.1:657 + §11.2:665 | 其他业务字段类型/约束/禁止字段不变；digest 逻辑绑定不变 | R3.2.4 §4.1.1 |
| R3.2.4 §12.2:793 / §12.3:811 E3 槽位 `joint_decision_digest` | R3.2.6 §11.2:665 | 8/27/33/61 计数口径不变，仅替换槽位名 | R3.2.4 §12.2、§12.3 |
| R3.2.4 §4.3.1:281 "digest 用决定者公钥验签" | R3.2.5 §7.1:304 作废声明；R3.2.6 §7.1/§7.6 | step 1–6、8–9 保留 | R3.2.4 §4.3.1 |

---

## 9. 与帧级摘要、签名的关系（DEC01-E 汇总）

- `VERIFIED`：域常量字节值以 R3.2.6 §10.1:629–635 为准；`DOMAIN_PAYLOAD`/`DOMAIN_RECORD`/`DOMAIN_SIGNATURE` 在 R3.2.6 与 R3.2.7/8/9 中一致继承。
- `PROPOSED`：payload 序列化变化不得改变帧头、帧长公式、`commit_marker`、摘要链、Writer 签名输入。`REPORTED`：现有 `iam_ccj.py` 已按该链做帧级检查，`iam_ccj_writer_signature.py` 已按该边界验外层签名；DEC01 不修改二者。
- `PROPOSED`：payload 编码必须唯一 canonical；否则同一逻辑 COMMIT 会产生不同 `payload_digest`/`record_digest`，破坏扫描确定性与引用锚。
- `PROPOSED`：版本升级路径沿用 R3.2.4 §5.3:380：新 payload 编码版本必须定义新域常量，旧域常量仍验证旧帧，双版本并存，不覆盖。

---

## 10. 安全性质与失败边界（DEC01-F 汇总）

| 性质 | 结论 | 依据 |
|---|---|---|
| 唯一决定对象 | 完整 `jd_full_bytes`；不得退回"只比 digest" | `VERIFIED` §7.7:426；`PROPOSED` D2 |
| 双签名不可绕过 | 两份签名按规范消息分别验签；digest 不是签名替代物 | `VERIFIED` §7.6:417–419 |
| 无第二权威来源 | 不独立编码权威 digest 字段；无声明值/真实 JD 分叉 | `PROPOSED` D2 |
| 查找语义隔离 | 公钥只由 `actor_key_id → actor_keys`、`decider_key_id → decider_keys` 解析；COMMIT/E2 `key_id` 仅守卫 | `VERIFIED` §7.4:388–393；DEC04 REV2 §4.1 |
| 身份声明不等于身份来源 | `decided_by`/`decider_id` 声明值不替代验签成功映射 | `VERIFIED` §7.6:417；§12:686 |
| 层级不混淆 | 顶层字段实例与 JD 受签名字段分别比较；不以 E2 通过替代 COMMIT 检查 | `VERIFIED` DEC04 REV2 §4.1 |
| 确定性 | 唯一 canonical payload bytes；未知/重复/乱序 fail closed | `PROPOSED` + `VERIFIED` §5.1/§4.1.1:148 |

---

## 11. DEC02 / DEC03 / B6-C 边界

### 11.1 DEC02（`BLOCKED`，本 Dossier 不进入）

明确保留给 DEC02，DEC01 不给最终值：

- tag 的物理宽度；
- length prefix 的物理宽度与字节序；
- value 的精确物理编码规则；
- TLV 重复/乱序/未知字段的底层处理规则；
- 嵌套对象（内嵌 JD）的长度边界物理表示；
- 最终 payload 二进制 fixture。

DEC01 只冻结"有序字段序列 + 唯一有界内嵌 JD"的**组织形式**，不提前冻结上述细节。

### 11.2 DEC03（`BLOCKED`，本 Dossier 不裁决）

- `confirmed_record_digest` 镜像等式；
- 外层 `witness_counter` 与 Witness Receipt 内层字段 8 的镜像等式；
- Witness Receipt 与 WITNESS_ACK 的镜像绑定。

DEC01 只记录：这些字段按 R3.2.4 §4.1.1:146 **禁止**出现在 COMMIT payload，因此 payload 模型不对其产生任何裁决。

### 11.3 B6-C（`BLOCKED`，本 Dossier 不实现）

- 不新增/修改 COMMIT decoder、COMMIT verifier、最终 COMMIT validity、`COMMIT_PRECHECK`；
- 不修改 B1–B6-B.1 实现或测试；
- B6-C 可复用 B5 `VerifiedTrustRootSnapshot`、B6-B `verify_joint_decision_v1`/`compute_joint_decision_digest`、Writer 验签与 CCJ parser；只新增 payload 解析 + 语义绑定；
- 候选清点不得输出 `VALID_COMMIT_PRESENT`（R3.2.10-R1 §2:41）；最终判定需满足 §4:90–101 八项条件。

---

## 12. 未解决问题与风险

| 编号 | 事项 | 状态 | 影响 |
|---|---|---|---|
| R-1 | R3.2.4 §4.1.1:140 / §12.2:793 / §12.3:811 旧 digest 槽位与新模型字面冲突 | `BLOCKED` | 需规范维护者正式勘误；本 Dossier 只记录建议替换关系（§8.1），不修改规范 |
| R-2 | `REPORTED` R3.2.4 §5.3:374–376 三个域常量十六进制字节正确，但括号字节数写作 16/16/13；R3.2.6 §10.1:631–633 为 16/15/12 | `VERIFIED`（文本差异）/ `PROPOSED`（勘误协调） | 十六进制字节值一致，不构成协议歧义；字节数括注属文本错误，DEC01 不改变常量，留规范勘误协调 |
| R-3 | R3.2.6 §7.2:347–358 表格写 `uint16 BE`，§7.3:369 canonical 公式写 `u32be` | `VERIFIED`；DEC04 REV2 §13.1③ 已记录 | 属 JD 对象层历史表述差异；B6-B 按 §7.3 实现；DEC01 不裁决 |
| R-4 | DEC02 物理 TLV 规则未冻结 | `BLOCKED` | 无法产出最终 payload 二进制 fixture；B6-C 无法完成 decoder |
| R-5 | DEC03 镜像等式未冻结 | `BLOCKED` | 若未来选择 D3（非权威镜像 digest），须先完成 DEC03 并同步槽位计数 |
| R-6 | 无 COMMIT payload decoder 实现（`REPORTED`） | `BLOCKED` | 本阶段为纯设计；不得描述成已实现或已验证 |
| R-7 | D2 推荐方案尚未获独立审查与协议负责人决议 | `PROPOSED` | 不得声称 DEC01 APPROVED 或规范已冻结 |
| R-8 | `revocation_epoch` 原 Dossier 同时允许"可选 + 缺省 0"与"唯一 canonical bytes"，两种物理形式（缺失 / 显式 0）语义同为 0 | `PROPOSED`（REV1 决议：始终显式编码，缺失 fail closed）/ `BLOCKED`（历史 payload 兼容性无既有样本可验证） | 不规范化则 `payload_digest`/`record_digest` 不唯一；REV1 在 §5.2/§6/§13 统一为"始终编码"；不改变业务"可选/缺省 0"语义 |

---

## 13. 最终推荐决议

```text
[PROPOSED] DEC01-A：规范化有序字段序列 + 完整 JD 作为唯一有界内嵌对象；v1 不设扩展字段；不冻结 tag/length 物理细节。
[PROPOSED] DEC01-B：13 个逻辑字段槽位（12 必需 + 1 可选 revocation_epoch）按 §6 表保留；物理字段实例数由规范化后的可选字段表示决定；key_id/decided_by 保留为一致性守卫实例；sequence/epoch 不进 payload。
[PROPOSED] DEC01-B（REV1 补充）：revocation_epoch 唯一 canonical 表示 = 始终显式编码 uint64 BE（业务缺省写 0）；"字段缺失"形式 fail closed，不接受"缺失 ≡ 0"的等价物理编码；不改变业务"可选/缺省 0"语义。
[PROPOSED] DEC01-C：内嵌值 = B6-B encode_joint_decision_v1() 的 jd_full_bytes；原样承载、不重编码、不二次解释；复用 B6-B 双验签。
[PROPOSED] DEC01-D：采用 D2 —— 不独立编码权威 digest 字段；d_commit 从 COMMIT.payload.joint_decision 重算，必须与 Witness 字段 10、SERVING_ADMITTED 引用逐字节比较；不验签 digest。
[PROPOSED] DEC01-E：帧级域常量、摘要链、签名输入、帧头与长度公式全部不变；payload 必须唯一 canonical。
[PROPOSED] DEC01-F：失败语义按 §5.6 分类 fail closed；具体错误码与底层 TLV 规则留给 DEC02/B6-C。
[BLOCKED]  R3.2.4 旧字段表/槽位表勘误；R-2/R-3 文本差异；DEC02/DEC03/B6-C；正式规范冻结。
```

本 Dossier 的建议不推翻 R3.2.6 的完整 JD 双签名要求与 §7.6 语义绑定顺序；未新增协议字段、未改变 JD 结构、未改变签名算法或签名输入、未改变帧级协议。

---

## 14. 规范证据行号与原文摘录（全部 `VERIFIED`，来自固定提交）

| 位置 | 原文摘录 |
|---|---|
| R3.2.4 §4.1.1:134–148 | "`activation_id` 必需 opaque string…"；"`key_id` 必需 string 信任根已知 key"；"`joint_decision_digest` 必需 raw SHA-256…决定者签名，激活主体转签确认"；"`external_witness_id`/`witness_counter`/`witness_receipt` 禁止"；"未知字段 禁止 → `UNKNOWN_FIELD`" |
| R3.2.4 §4.3.1:281 | "`joint_decision_digest` 用决定者公钥验签通过；否则 `JOINT_DECISION_SIGNATURE_INVALID`" |
| R3.2.4 §5.1:338–345 | "`payload_digest = H(DOMAIN_PAYLOAD || payload_bytes)` → `record_core = header_bytes || payload_bytes || payload_digest || commit_marker` → `record_digest = H(DOMAIN_RECORD || record_core)` → `signature = Ed25519(signer_key, DOMAIN_SIGNATURE || record_digest)`" |
| R3.2.4 §5.5:398 | "`record_length = 193 + payload_length`，`MAX_RECORD_LEN = 1048576`…`commit_marker`（ASCII `CMT\0END!`，8 字节）只是结构完整性终止标记" |
| R3.2.4 §12.3:811–817 | "E3 Commit/Witness State 顶层 … `joint_decision_digest`, `durability_level` \| 8"；"同一语义值的实例引用…不重复计为不同实体" |
| R3.2.5 §7.1:304 | "R3.2.4 §4.3.1 步 7…**在本轮作废**…摘要只用于绑定与比较" |
| R3.2.5 §7.4:348 | "重算 `joint_decision_digest` 并与 **COMMIT payload 中的派生值**逐字节比较 … **不得**把 digest 交给任何验签函数" |
| R3.2.5 §7.5:354 | "COMMIT 必须携带完整 JointDecision 对象（含两签名）作为 payload 字段 `joint_decision`，`joint_decision_digest` 为其不可变派生值" |
| R3.2.6 §7.1:340 | "`joint_decision_digest` 是 SHA-256 摘要，不是签名，不是可验签对象" |
| R3.2.6 §7.2:342–363；§7.3:381 | "16 个：14 unsigned + 2 签名"；字段 15/16 定义；"字段顺序固定 1→16；长度前缀 uint32 BE"（该纪律原文在 §7.3:381，不在 §7.2 表内） |
| R3.2.6 §7.3:368–382 | "`jd_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..14)`"；"`joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)`"；"`jd_full_bytes` …仅用于序列化/携带，不作为任何签名的输入" |
| R3.2.6 §7.4:393 | "E2 `key_id` **必须**等于 … `actor_key_id`…COMMIT `key_id` 仅作一致性守卫，不独立指向另一把公钥" |
| R3.2.6 §7.6:416–422 | 共七个编号项：第 1–6 项为操作性验证步骤（第 4 项"与 COMMIT payload、Witness Receipt 字段 10、SERVING_ADMITTED 引用逐字节比较"），第 7 项（`:422`）为绑定闭合证明："COMMIT 携带完整 `jd_full_bytes`"并总结 digest/两签名/完整 JD 的绑定关系，非额外验签操作 |
| R3.2.6 §7.7:426–429 | "COMMIT 必须携带完整 JointDecision 对象（含两签名）作为 payload 字段 `joint_decision`…不得仅携带无法解析的 digest"；"三者任一不等 → `JOINT_DECISION_MISMATCH` → S7" |
| R3.2.6 §10.1:631–635 | 五个域常量的精确 ASCII/十六进制字节值 |
| R3.2.6 §11.1:657 | "派生（`serving_state`、`joint_decision_digest`）不计入持久化输入字段" |
| R3.2.6 §11.2:665–671 | "E3 Commit/Witness 顶层 … `joint_decision` … 8"；"派生（不计入）…`joint_decision_digest`（两处引用实例仍按槽位计）" |
| R3.2.7 §7.7:505 / R3.2.8 §7.7:531 | "COMMIT 必须携带完整 JointDecision 对象（含两签名）…不得仅携带无法解析的 digest" |
| R3.2.9 §6.2:228 | Witness Receipt "对象 12 字段（11 unsigned + 1 签名）… `joint_decision_digest`(raw32)" |
| R3.2.9 §11:672–673 | E3 槽位含 `joint_decision`，E4* 含 `joint_decision_digest` |
| R3.2.10-R1 §2:41 | "它**不得**输出最终 `VALID_COMMIT_PRESENT`，也不代表配置层证据已通过验证" |
| R3.2.10-R1 §4:90–101 | `VALID_COMMIT_PRESENT` 的八项必要条件；"候选清点结果不得提前替代上述八项条件" |

---

## 15. 自检

```text
[REPORTED] 与 DEC04 REV2 冲突检查：无。§5 完整 JD 双签名、digest 派生、key 绑定、§7.6 第 1–6 项操作步骤顺序与第 7 项绑定闭合证明均沿用；本 Dossier 只决定物理承载与字段模型。
[REPORTED] DEC02 提前裁决检查：无。未冻结 tag 宽度、length 前缀宽度/字节序、value 物理编码、底层重复/乱序规则、二进制 fixture。
[REPORTED] DEC03 提前裁决检查：无。未定义任何镜像等式，仅记录 COMMIT payload 禁止这些字段。
[REPORTED] B6-C 提前启动检查：无。未修改/新增任何实现或测试文件。
[REPORTED] 协议范围检查：未新增字段、未改变 JD 结构、未改变签名算法/输入、未改变帧级协议。
[REPORTED] 标注检查：推荐方案均标 PROPOSED；R3.2.4 旧表冲突与 R-2/R-3 文本差异均如实记录，未伪装成 VERIFIED 结论。
[REPORTED] REV1 修订 A 检查：正文（§17 之前）已无旧的步骤数量简称；§2/§7/§14/§15 统一为"七个编号项＝第 1–6 项操作步骤＋第 7 项绑定闭合证明"；第 7 项不再被称作额外验签。
[REPORTED] REV1 修订 B 检查：§5.2/§5.6/§6/§13/风险 R-8 对 revocation_epoch 一致表述为"始终显式编码、缺省写 0、缺失 fail closed"；业务可选语义未改；历史兼容性如实标 BLOCKED。
[REPORTED] REV1 修订 C 检查：§3/§6/§13 统一为"13 逻辑槽位＝12 必需＋1 可选"；正文已无把计数直接称为物理实例数或业务字段数的旧表述；物理实例数统一表述为"由规范化后可选字段表示决定"。
```

## 16. 最终状态

```text
DEC01_DOSSIER_REV1_READY_FOR_INDEPENDENT_REVIEW
```

该状态仅表示 REV1 三项修订已完成、可供独立审查；**不代表 DEC01 APPROVED 或冻结**。DEC02 / DEC03 / B6-C 继续 `BLOCKED`，正式规范冻结尚未发生。

---

## 17. REV1 修订记录（独立审查三项意见）

本 REV1 以 `21fb834cdc092aa3eebb9be3d92362c722cf6664`（原 DEC01 Dossier）为直接父提交，**原文件保留不覆盖**；仅修复独立审查指出的三项一致性问题，不重新设计 DEC01 核心方案（方案 A / D2 / 完整 JD 内嵌 / key 守卫 / 帧级边界均沿用，见 §6.1 等价结论段与 §13）。

| 修订 | 位置 | 修改前语义 | 修改后语义 | 协议边界 |
|---|---|---|---|---|
| A | §2（原 :58）、§7（原 :238）、§14（原 :362）、§15（原 :378） | 多处把 R3.2.6 §7.6 简称"六步顺序"，同时 §14 又引用"第 7 步"，内部不一致 | 统一为"七个编号项：第 1–6 项为操作性验证步骤（顺序不变），第 7 项（§7.6:422）为绑定闭合证明（digest/两签名/完整 JD 的关系，非额外验签操作）"；第 1–6 项顺序与术语全章一致 | 不改第 1–6 项顺序；不把第 7 项当作密码学验签；不把 §7.7 完整 JD 要求移入 §7.6；保留第 7 项闭合性质总结。依据固定提交 `da09731` 的 R3.2.6 §7.6:414–422 原文（`VERIFIED`） |
| B | §5.2 REV1 补充决议、§6 字段表 `revocation_epoch` 行、§13、风险 R-8 | 原 Dossier 同时规定 `revocation_epoch` 可选/缺省 0、存在时参与 canonical bytes、唯一 canonical 表示，未解决"缺失 ≡ 0"与"显式 0"两种物理形式 | 决议"始终显式编码 uint64 BE（缺省写 0）"为唯一 canonical 表示；"字段缺失"形式 fail closed；明确不改变业务"可选/缺省 0"语义；无既有 payload 样本可验证历史兼容性，标注 `BLOCKED` | 不推给 DEC02；不新增字段；不改 R3.2.4 §4.1.1:144 的业务语义；物理 tag/length 细节仍属 DEC02 |
| C | §3 问题定义表（原 :71）、§6 字段计数说明（原 :221）、§13（原 :334） | "13 个业务/对象字段"与"13 个物理字段实例"混用，未反映 `revocation_epoch` 可选性 | 统一为"13 个逻辑字段槽位 = 12 必需 + 1 可选"；物理实例数由规范化后的可选字段表示决定（REV1 决议下恒 13）；与 §5.2/§6/§13 一致 | 仅澄清计数口径，不改变字段集合、不增减槽位、不影响 R3.2.6 §11.1/§11.2 的 8/27/33/61 计数 |

**不改变的协议边界（复核）**：完整 JD 双签名与 §7.6 语义绑定（DEC04 REV2 已确认）未重开；D2 digest 逻辑比较值与物理字段区分未重开；`key_id`/`decided_by` 守卫未改；帧级域常量/摘要链/Writer 签名输入/帧头/长度公式未改；DEC02/DEC03/B6-C 边界未扩；R3.2.4 旧字段表字面冲突仍为 `BLOCKED`，等待规范勘误。

---
