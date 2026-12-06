# P2.5.1-R5.1.8 — DEC03 WITNESS_ACK 外层 `confirmed_record_digest` 镜像关系设计 Dossier

> 本 Dossier 是 **DEC03 协议决议材料**：裁决 `WITNESS_ACK.confirmed_record_digest` 与 Witness Receipt 字段 9 `commit_record_digest`、被引用 COMMIT 帧 `record_digest` 之间的镜像相等关系。
> 它不是实现任务、不是正式规范修订、不实现 WITNESS_ACK payload decoder、不进入 B6-C。
> 固定 parent：`c3dab1a0d0e09602c283f5771eae3097c32b7f26`（DEC02 REV2）；目标状态：`DEC03_DOSSIER_READY_FOR_INDEPENDENT_REVIEW`。**不代表 DEC03 已批准或冻结**。
> 标注纪律：`VERIFIED` = 固定 parent 实读原文或可独立核验的 Git 事实；`REPORTED` = 本地门禁/自检/工作区报告；`PROPOSED` = 本 Dossier 候选设计；`BLOCKED` = 证据不足或仍未裁决；`TODO` = 已知待实现；`DEPLOY-UNKNOWN` = 部署状态未知。**不得把 `PROPOSED` 读作已冻结规范。**

---

## 1. 文档状态、固定基线与证据等级

### 1.1 固定基线

| 项目 | 值 | 证据 |
|---|---|---|
| 仓库 | `D:/Research/_publish/online-agent-budget-lab` | `REPORTED`（本地门禁） |
| origin | `https://github.com/kaikai-cao/online-agent-budget-lab.git` | `REPORTED`（本地门禁） |
| 固定 parent | `c3dab1a0d0e09602c283f5771eae3097c32b7f26` | `VERIFIED`（commit 存在） |
| parent tree | `6dd6788c193caf5c66010c90ef6fea2c2d4b61a1` | `VERIFIED` |
| parent 主题 | `docs(iam): fix DEC02 layer 1 canonical check timing (REV2)` | `VERIFIED` |
| 目标分支 | `p2-5-1-r5-1-8-dec03-confirmed-record-digest-mirror` | `REPORTED` |
| 目标 worktree | `D:/Research/online-agent-budget-lab-dec03-confirmed-record-digest-mirror` | `REPORTED` |
| 唯一新增文件 | `docs/research/DEC03-WITNESS-CONFIRMED-RECORD-DIGEST-MIRROR-DOSSIER.md` | `REPORTED` |

### 1.2 Phase 0 门禁记录（只读）

`REPORTED`：以下十项在创建分支/worktree 前完成，未更换基线、未覆盖既有分支、未复用既有 worktree。

| # | 门禁 | 结果 |
|---|---|---|
| 1 | 发布仓 origin 与固定 URL 一致 | PASS |
| 2 | 固定 parent commit 存在、类型为 commit、SHA 精确匹配 | PASS |
| 3 | parent tree = `6dd6788c...` | PASS |
| 4 | DEC02 REV2 blob = `499ab736...` | PASS |
| 5 | DEC04 REV2、R3.2.4、R3.2.6、R3.2.10、R3.2.10-R1、B6-A 相关文件存在且 blob 一致 | PASS |
| 6 | 目标本地分支不存在 | PASS |
| 7 | 目标远端分支不存在（`ls-remote --heads` 无输出） | PASS |
| 8 | 目标 worktree 路径不存在 | PASS |
| 9 | 发布仓 `git status --porcelain` 为空 | PASS |
| 10 | 历史 locked worktree、`AUTO_MERGE.lock` 仅记录、未触碰 | PASS |

### 1.3 证据等级

- GitHub commit / parent / tree / blob、固定文件原文：`VERIFIED`。
- 本地门禁、文档自检、交叉核对、worktree 状态：`REPORTED`。
- 镜像等式、验证顺序、错误分类、接口划分：`PROPOSED`，待独立审查。
- 正式规范修订、WITNESS_ACK 端到端实现、B6-C：`BLOCKED`。

---

## 2. DEC03 范围与非目标

### 2.1 范围

`PROPOSED` DEC03 只裁决以下逻辑关系，并给出可审查的验证顺序、错误边界与接口责任：

```text
WITNESS_ACK.confirmed_record_digest
    ==
WitnessReceipt.commit_record_digest          (字段 9)
    ==
Referenced_COMMIT.record_digest
```

三者均为 raw 32 字节 SHA-256 摘要，按完整原始字节精确相等比较。

### 2.2 非目标

本 Dossier 明确不做：

- 不修改 R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 任何规范文本；
- 不修改 DEC01 / DEC02 / DEC04；
- 不修改任何 `src/`、`tests/`；
- 不修改 Witness Receipt 的 12 字段结构，不改变字段 9 语义；
- 不重做 B6-A，不启动 B6-C；
- 不实现 WITNESS_ACK payload decoder；
- 不冻结 WITNESS_ACK 外层字段的物理 TLV 编码；
- 不宣称完整端到端验证已完成；
- 不以本 Dossier 替代正式规范修订。

---

## 3. 规范证据（固定 parent 实读）

### 3.1 R3.2.4 — 外层字段与帧级验证

| 证据 | 内容 | 等级 |
|---|---|---|
| R3.2.4 §4.1.2（`:152–161`） | `WITNESS_ACK` 外层必需字段：`external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`；配置字段与未知字段禁止 | `VERIFIED` |
| R3.2.4 §4.1.2（`:159`） | `confirmed_record_digest`：`raw SHA-256`，长度 32B，"必须命中某已验证 COMMIT 的 `record_digest`" | `VERIFIED` |
| R3.2.4 §4.3.2（`:285–295`） | 验证顺序：必需字段 → 禁止字段 → Witness 身份 → counter → receipt 长度 → Witness 验签 → `confirmed_record_digest` 命中 `commits`；悬空 → `WITNESS_DANGLING_REFERENCE`；引用尚未出现 → `WITNESS_REFERENCE_OUT_OF_ORDER` | `VERIFIED` |
| R3.2.4 §12.2（`:787`） | E3 的 `commit_record_digest` 是"不可变派生"，"被前序链/事件引用" | `VERIFIED` |
| R3.2.4 §12.2（`:792`） | E3 的 `confirmed_record_digest` 是"digest\|ABSENT"，"引用锚" | `VERIFIED` |

**规范缺口 1（`VERIFIED`）**：R3.2.4 §4.3.2 只要求 `confirmed_record_digest` 命中某个已验证 COMMIT 的 `record_digest`，**没有要求它与内层 Witness Receipt 字段 9 相等**。这正是 DEC03 要补的镜像比较。

**规范歧义 2（`VERIFIED`）**：R3.2.4 §4.1.2 表格"签名主体"列把 `confirmed_record_digest` 标为"同上"（即见证服务），但在 R3.2.6 §6.5/§6.6 中，外层字段实际由 **Writer 外层帧签名**覆盖。该列不能被读作"外层字段另有一份 Witness 独立签名"。本 Dossier 按 R3.2.6 的签名层次解释；该文字歧义列入 §12 `BLOCKED` 待正式澄清。

### 3.2 R3.2.6 — 内层 Receipt、外层镜像与验证顺序

| 证据 | 内容 | 等级 |
|---|---|---|
| R3.2.6 §6.2（`:243–267`） | Witness Receipt 12 字段（11 unsigned + 1 签名）；字段 9 `commit_record_digest` = raw 32B；字段 8 `witness_counter` 进入受签字节 | `VERIFIED` |
| R3.2.6 §6.2（`:262–266`） | 字段 1–11 按 tag 1..11 `tag(u8)‖len(u32be)‖value` 编码；`witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes)` | `VERIFIED` |
| R3.2.6 §6.5（`:304–309`） | WITNESS_ACK payload 含 Receipt 原文字节 + 外层镜像 `external_witness_id`、`witness_counter`、`confirmed_record_digest`；Writer 不得改写内层受签字段；"外层镜像字段必须与内层对应值逐字节相等" | `VERIFIED` |
| R3.2.6 §6.6（`:311–320`） | 八步验证顺序；第 5 步比较 `commit_record_digest`/`joint_decision_digest`/activation 三元组与被引用 COMMIT；第 6 步只列 `external_witness_id`、`witness_counter` 与内层字段 3、8；第 7 步才做 counter 状态裁决 | `VERIFIED` |
| R3.2.6 §11.1（`:656`） | 外层 `witness_counter` 降级为派生镜像，必须与内层字段 8 相等 | `VERIFIED` |
| R3.2.6 §11.2（`:665`） | E3 顶层 8 槽：`commit_record_digest`、`commit_state`、`external_witness_id`、`witness_counter(镜像)`、`witness_receipt`、`confirmed_record_digest`、`joint_decision`、`durability_level` | `VERIFIED` |

**规范缺口 3（`VERIFIED`）**：R3.2.6 §6.6 第 6 步的"外层镜像"枚举**漏列 `confirmed_record_digest`**；§6.5 的原则性要求（外层镜像与内层对应值相等）已存在，但没有落到显式比较步骤。DEC03 的任务就是把这个原则落实为确定性步骤与错误分类。

### 3.3 R3.2.10 / R3.2.10-R1 — 唯一有效 COMMIT

| 证据 | 内容 | 等级 |
|---|---|---|
| R3.2.10 §1.2（`:33`） | "有效 COMMIT" = 帧结构完整、帧签名与摘要链通过、§4.2 阶段 1–7 全过、JointDecision 绑定通过、在当前已验证前缀内唯一命中且引用一致 | `VERIFIED` |
| R3.2.10 §1.2（`:34`） | "依赖 COMMIT 的其他记录"包含 `WITNESS_ACK`；引用不存在的 COMMIT 属配置层失败 | `VERIFIED` |
| R3.2.10 §3.1（`:82–88`） | `COMMIT_PRECHECK` 五值；`MISSING_WITH_DEPENDENTS`、`INVALID_OR_CONFLICT` → `CONFIG_INVALID` → S7 | `VERIFIED` |
| R3.2.10-R1 §2（`:31–52`） | `COMMIT_CANDIDATE_SCAN` 只做候选清点，**不得**输出最终 `VALID_COMMIT_PRESENT` | `VERIFIED` |
| R3.2.10-R1 §4（`:74–101`） | 最终 `VALID_COMMIT_PRESENT` 的八项必要条件，包含唯一性、无分叉、无悬空引用 | `VERIFIED` |
| R3.2.10-R1 §5（`:105–121`） | 阶段一 `INVALID`/`UNKNOWN` 与最终 `INVALID`/`UNKNOWN` 一律 fail closed | `VERIFIED` |

**DEC03 必须沿用（`VERIFIED` 规范 + `PROPOSED` 实现要求）**：镜像比较只能对"最终 `VALID_COMMIT_PRESENT` 且唯一命中"的 COMMIT 执行；不得把候选清点、帧存在或结构可识别当作 COMMIT 有效性。

### 3.4 DEC04 REV2 — 字段来源与类型规则

| 证据 | 内容 | 等级 |
|---|---|---|
| DEC04 REV2 §4（`:56–83`） | 字段来源矩阵：`confirmed_record_digest` 属见证服务镜像；`witness_counter` 外层为内层字段 8 派生镜像 | `VERIFIED` |
| DEC04 REV2 §4（`:81–83`） | 明确"`confirmed_record_digest` 镜像等式由 DEC03 裁决，本阶段不定义" | `VERIFIED` |
| DEC04 REV2 §4.2（`:104–113`） | raw 32 字节摘要按完整 32 字节原始字节比较；禁止字符串化、大小写转换、截断、补零、隐式转换 | `VERIFIED` |
| DEC04 REV2 §9–12（`:215`） | DEC03 仅确认来源，镜像等式本身未裁决 | `VERIFIED` |

---

## 4. 三方字段来源矩阵

`PROPOSED` 权威来源与层级如下。**不新增字段，不改变 12 字段 Receipt 结构。**

| 字段 | 所属层 | 是否受签 | 签名覆盖者 | 权威来源 | 说明 |
|---|---|---|---|---|---|
| `confirmed_record_digest` | WITNESS_ACK 外层 payload | 是 | Writer 外层帧签名 | 外层镜像 | 不得进入内层 Receipt 签名消息 |
| `commit_record_digest` | Witness Receipt 字段 9 | 是 | Witness 内层签名 | Witness 签名保护 | 12 字段结构不变，语义不变 |
| `record_digest` | 被引用 COMMIT 帧 | 否（帧级派生） | 不单独签 | `H(DOMAIN_RECORD || record_core)` | CCJ 帧派生事实，非 payload 字段 |

补充关系（`VERIFIED` 规范 + `PROPOSED` 一致性要求）：

- E3 顶层 `commit_record_digest`（R3.2.4 §12.2:787）是同一帧派生引用的持久化槽位，与被引用 COMMIT 的 `record_digest` 相等；它不是第四个独立摘要值。
- E3 顶层 `confirmed_record_digest`（R3.2.4 §12.2:792）是外层镜像的持久化槽位，应等于同一值。
- 因而不存在"外层摘要 vs E3 摘要 vs 内层摘要"的三份独立语义；只有一份被引用 COMMIT 的 `record_digest` 与多个镜像/引用槽位。

`PROPOSED` 明确禁止：

- 不把 `confirmed_record_digest` 加入 Witness Receipt 的 12 字段；
- 不改写字段 9 的含义或编码；
- 不把外层镜像解释为第二份独立 Witness 声明；
- 不以 E3 镜像槽位替代内层受签字段。

---

## 5. 现有实现与测试证据

### 5.1 B6-A 已完成的内层绑定

`VERIFIED`（`src/online_budget/iam_witness_receipt_semantics.py`）：

- `validate_witness_receipt_semantic_binding()` 在 R2 执行
  `receipt.commit_record_digest == commit_facts.record_digest`；
  不相等抛 `CommitDigestMismatch`。
- R3 执行 `joint_decision_digest` 三方比较；R4 比较 activation 三元组；R5 要求 `ACTIVATE`；R6 分类 `WITNESS_CONFIRMED`/`WITNESS_DISPUTED`；R7 仅透传已签 `witness_counter`，**不做 counter 状态比较、不写 SQLite、不做 CCJ 外层镜像比较**。
- 模块 docstring 明确：不是完整 CCJ validator，不是 COMMIT/JointDecision 密码学验证器，不重跑 Trust Root 验证，不解析 CCJ，不验证 Writer 外层签名，不处理外层镜像，不能证明调用方提供的 COMMIT facts 已真实、唯一、完整验证。

`VERIFIED` 测试（`tests/test_iam_witness_receipt_semantics.py`）覆盖：
`test_c01_record_digest_match`、`test_c02_record_digest_mismatch`、`test_h01_commit_digest_has_priority_over_later_conflicts`，以及 counter 透传 `test_g01`–`test_g04`、无状态确定性 `test_i03`。

### 5.2 B3 Witness 内层签名验证

`VERIFIED`（`src/online_budget/iam_witness_receipt_verifier.py`）：`verify_receipt_v2()` 只验证
`DOMAIN_WITNESS_RECEIPT_V2 || build_unsigned_bytes(receipt)` 的 Ed25519 签名；不解析 CCJ、不验证 Writer 外层签名、不解析 Trust Root、不做 COMMIT 语义。测试覆盖合法 fixture、错公钥、签名位翻转、unsigned 字段篡改、digest 字段篡改、v1 域拒绝等。

### 5.3 B5 Witness 身份与密钥解析

`VERIFIED`（`src/online_budget/iam_witness_key_resolution.py`）：在已验证 Trust Root 快照上做
`external_witness_id → witness_id → witness_key_id → public_key` 精确绑定；不解析 CCJ、不加 counter/COMMIT/JointDecision 语义。

### 5.4 CCJ parser 当前能力

`VERIFIED`（`src/online_budget/iam_ccj.py`）：

- 严格解析物理帧、帧类型、payload 原始字节、`payload_digest`、`commit_marker`、`record_digest`、`previous_record_digest`、sequence 连续性与 prev 链。
- `CcjFrame` 保留 `payload`、`record_digest`、`frame_body_without_signature`、`signature_input`。
- `scan_commit_candidate()` 只返回四态候选，**从不返回最终 COMMIT 有效性**。
- docstring 明确不验证 Writer/内层签名、不验证 Trust Root、不判断 COMMIT 有效性。
- **没有** WITNESS_ACK payload 字段级解析，**没有** `confirmed_record_digest` 与内层字段 9 的比较。

### 5.5 Writer 外层签名验证

`VERIFIED`（`src/online_budget/iam_ccj_writer_signature.py`）：只验证 Writer 外层帧签名，复用 `CcjFrame.signature_input`；不解析 payload schema、不验证内层 Witness/Decider 签名、不检查 genesis digest、不读时钟、不输出 `CONFIG_LAYER_*`。

### 5.6 测试边界与事实标记

`VERIFIED`：

- `tests/test_iam_ccj.py` 的 frame helper 使用通用测试 payload，不是真实 WITNESS_ACK payload 的端到端测试；测试覆盖候选四态与结构/链失败，不覆盖外层镜像。
- `tests/test_iam_witness_receipt_verifier.py` 证明内层签名验证，不证明外层镜像等式。
- `tests/fixtures/witness_receipt_v2/manifest.json` 的 `field_name_note` 把历史别名 `confirmed_record_digest` 映射到内层 `commit_record_digest`；这是**测试历史别名**，不是本 Dossier 讨论的 WITNESS_ACK 外层字段，不能混用。

`VERIFIED` 全仓检索结论：`confirmed_record_digest` 只出现在 `docs/` 与上述 fixture 说明中，**未出现在任何 `src/` 实现**。

因此必须如实标记：

```text
B6-A inner digest binding (Receipt field 9 == COMMIT record_digest) = IMPLEMENTED
CCJ outer confirmed_record_digest mirror comparison               = NOT IMPLEMENTED
WITNESS_ACK payload field-level decoder                           = NOT IMPLEMENTED
Full WITNESS_ACK end-to-end verification                          = NOT ESTABLISHED
```

---

## 6. 镜像等式候选与推荐方案

### 6.1 候选方案

| 方案 | 内容 | 评估 |
|---|---|---|
| M1 | 只保留 R3.2.4 的"外层命中某 COMMIT"检查，不比较内层字段 9 | 拒绝：外层与内层可指向不同 COMMIT，形成跨层引用分叉 |
| M2 | 只比较内层字段 9 与 COMMIT，不比较外层 | 拒绝：Writer 可改写外层引用而不破坏内层签名，外层声明无约束 |
| M3（推荐） | 三方精确相等：外层 = 内层字段 9 = 被引用 COMMIT `record_digest`；且 COMMIT 必须最终有效且唯一 | **推荐**：消除跨层分叉，且不新增信任根或签名声明 |

### 6.2 推荐决议（`PROPOSED`）

```text
WITNESS_ACK.confirmed_record_digest
    ==
WitnessReceipt.commit_record_digest
    ==
Referenced_COMMIT.record_digest
```

约束：

1. 三者均为 raw 32 字节 SHA-256 digest。
2. 比较采用**完整 32 字节原始值精确相等**；禁止字符串化、hex 大小写转换、截断、补零、Unicode 归一化或任何隐式转换。
3. 外层 `confirmed_record_digest` **不进入**内层 Witness Receipt 的签名消息。
4. 内层字段 9 已由 Witness 签名保护；外层字段由 Writer 外层帧签名覆盖。
5. 镜像相等只建立跨层一致性，**不**使外层字段成为独立 Witness 证明、第二份确认或新的信任根。
6. 被引用 COMMIT 必须是当前已验证前缀内**最终 `VALID_COMMIT_PRESENT` 且唯一命中**的 COMMIT；不得用候选状态替代。

### 6.3 为什么不是"四份独立值"

`PROPOSED`：E3 的 `commit_record_digest` 与 `confirmed_record_digest` 是同一 `record_digest` 的引用/镜像槽位（R3.2.4 §12.2:787、:792；DEC04 §4），因此实现应把三方镜像作为核心不变量，并保证 E3 两个槽位与之一致；不得各自独立解释。

---

## 7. 验证顺序与错误优先级

### 7.1 推荐顺序（`PROPOSED`）

在**不破坏** R3.2.6 §6.6 既有顺序的前提下，把镜像比较显式插入第 6 步之前：

1. CCJ 公共帧结构、长度、摘要链、prev 链、sequence 连续性检查。
2. Writer 外层帧签名验证。
3. 内层 Witness Receipt 严格解析 + Witness 签名验证。
4. Witness 三标识（`external_witness_id` / `witness_id` / `witness_key_id`）与 Trust Root 绑定、密钥用途/有效期/撤销检查。
5. 内层 `commit_record_digest`、`joint_decision_digest`、activation 三元组与**唯一最终有效 COMMIT** 比较。
6. **外层 `confirmed_record_digest` 与内层字段 9 比较**（DEC03 新增）。
7. 其余外层镜像（`external_witness_id` ↔ 字段 3、`witness_counter` ↔ 字段 8）比较，并用内层已验签 `witness_counter` 做单调/重复/冲突/重放裁决。
8. 全部通过后才接受该 WITNESS_ACK，并加入 `witnesses`。

### 7.2 位置论证

- 不能早于第 3 步：外层镜像必须与已解析、已验签的内层字段 9 比较，否则比较对象不可信。
- 不能早于第 5 步：需先确定被引用 COMMIT 唯一且最终有效，否则"命中某 COMMIT"可能命中候选或非唯一集合。
- 必须早于第 7 步：counter 裁决是有状态操作（更新 `M(witness_id)`）；镜像失败必须在任何状态变更前 fail closed，避免无效帧推进计数。
- 第 7 步继续遵循 R3.2.6 §6.3：单调性只用内层已验签 counter，外层 counter 仅作镜像一致性检查。

### 7.3 错误优先级与分类（`PROPOSED`）

四类既有失败边界保持，不新增主错误类别；以下为 WITNESS_ACK 集成层建议错误码，**名称均为 `PROPOSED`，未冻结**。

| 场景 | 失败层 | 建议错误码 | 是否继续后续验证 |
|---|---|---|---|
| 外层字段缺失/重复/未知/长度非 32B | 外层 payload schema | `WITNESS_FIELD_INVALID` / `WITNESS_FIELD_ENCODING` | 否 |
| 内层字段 9 长度非 32B | Receipt 字段验证 | `WITNESS_RECEIPT_FIELD_INVALID` | 否 |
| 内层字段 9 ≠ COMMIT `record_digest` | 第 5 步语义绑定 | `WITNESS_COMMIT_DIGEST_MISMATCH`（复用 B6-A `CommitDigestMismatch` 语义） | 否 |
| 外层 ≠ 内层字段 9 | 第 6 步镜像 | `WITNESS_CONFIRMED_DIGEST_MISMATCH` | 否 |
| COMMIT 不存在 | 第 5 步引用 | `WITNESS_DANGLING_REFERENCE` | 否 |
| COMMIT 引用未来帧/前序未出现 | 第 5 步顺序 | `WITNESS_REFERENCE_OUT_OF_ORDER` | 否 |
| COMMIT 多候选/引用不唯一 | 第 5 步唯一性 | `WITNESS_COMMIT_AMBIGUOUS` | 否 |
| COMMIT 未通过最终有效性 | 第 5 步前置 | `WITNESS_COMMIT_NOT_VALIDATED` | 否 |
| Witness 内层签名无效 | 第 3 步 | `WITNESS_SIGNATURE_INVALID` | 否 |
| Writer 外层签名无效 | 第 2 步 | `WRITER_FRAME_SIGNATURE_INVALID` | 否 |
| counter 回退/重复冲突/重放 | 第 7 步 | `WITNESS_COUNTER_REGRESSION` / `WITNESS_COUNTER_CONFLICT` / `WITNESS_COUNTER_REPLAY` | 否 |
| 外层 counter ≠ 内层字段 8 | 第 7 步镜像 | `WITNESS_COUNTER_MISMATCH` | 否 |

首错即停；同一失败只分配一个主错误码；诊断标签不得成为第二主错误码。

---

## 8. 反例与唯一预期结果

`PROPOSED` 以下 12 个反例均以"其余字段/签名/链均合法"为前提，只改变指定条件。记外层为 `O`，内层字段 9 为 `I`，COMMIT 为 `C`。

| # | 场景 | 预期 | 失败层 | 建议错误码 | 进入后续验证 |
|---|---|---|---|---|---|
| 1 | `O == I == C` | 接受 | — | — | 是（第 8 步） |
| 2 | `O ≠ I`，`I == C` | 拒绝 | 第 6 步镜像 | `WITNESS_CONFIRMED_DIGEST_MISMATCH` | 否 |
| 3 | `O == I`，`I ≠ C` | 拒绝 | 第 5 步语义 | `WITNESS_COMMIT_DIGEST_MISMATCH` | 否（不进入第 6 步） |
| 4 | `O ≠ I ≠ C`，三者互不相等 | 拒绝 | 第 5 步（先命中内层≠COMMIT） | `WITNESS_COMMIT_DIGEST_MISMATCH` | 否 |
| 5 | 内层 `I` 长度 ≠ 32B | 拒绝 | Receipt 字段验证 | `WITNESS_RECEIPT_FIELD_INVALID` | 否 |
| 6 | 外层 `O` 长度 ≠ 32B | 拒绝 | 外层 schema | `WITNESS_FIELD_INVALID` | 否 |
| 7 | 内层 Witness 签名无效，即使 `O == I == C` | 拒绝 | 第 3 步 | `WITNESS_SIGNATURE_INVALID` | 否 |
| 8 | Writer 外层签名无效，即使 `O == I == C` | 拒绝 | 第 2 步 | `WRITER_FRAME_SIGNATURE_INVALID` | 否 |
| 9 | COMMIT 不存在或未通过最终有效性 | 拒绝 | 第 5 步前置 | `WITNESS_DANGLING_REFERENCE` / `WITNESS_COMMIT_NOT_VALIDATED` | 否 |
| 10 | COMMIT 存在多个匹配候选或引用不唯一 | 拒绝 | 第 5 步唯一性 | `WITNESS_COMMIT_AMBIGUOUS` | 否 |
| 11 | WITNESS_ACK 引用未来 COMMIT（前序未出现） | 拒绝 | 第 5 步顺序 | `WITNESS_REFERENCE_OUT_OF_ORDER` | 否 |
| 12 | 外层镜像匹配，但 `witness_counter` 回退或与内层冲突 | 拒绝 | 第 7 步 | `WITNESS_COUNTER_REPLAY` / `WITNESS_COUNTER_CONFLICT` | 否 |

补充优先级说明（`PROPOSED`）：

- #4 中同时存在内层≠COMMIT 与外层≠内层：按第 5 步先返回 `WITNESS_COMMIT_DIGEST_MISMATCH`，不得先报镜像错误。
- #2 中内层与 COMMIT 一致，但外层分叉：只报镜像错误；不重新打开 COMMIT 验证。
- #12 中镜像通过但 counter 失败：仍拒绝；镜像通过不豁免状态裁决。

---

## 9. 安全属性与明确不保证的性质

### 9.1 各自证明什么

| 机制 | 证明/建立 | 不证明 |
|---|---|---|
| Witness 内层签名（字段 1–11） | 持有 `witness_key_id` 对应私钥的主体签署了该 Receipt 的字段 9、8、activation 三元组与 `joint_decision_digest` | 不证明 COMMIT 本身有效、不证明业务副作用、不证明 counter 全局单调（持久化 `TODO`） |
| Writer 外层帧签名 | 持有 `writer_key_id` 私钥的主体编码了该帧，覆盖外层镜像字段 | 不等价于 Witness 签名；不证明 Witness 真实；不证明配置正确 |
| COMMIT `record_digest` | 帧级摘要链对 COMMIT 帧正文的派生绑定 | 不是签名；不单独证明 COMMIT 语义有效 |
| DEC03 外层镜像相等 | 外层引用与 Witness 已签名的内层引用一致，二者共同指向同一 COMMIT | 不新增信任根、不产生第二份独立确认、不替代 COMMIT 完整验证 |

### 9.2 镜像相等能防止什么

`PROPOSED`：防止 Writer（或任何能改写外层 payload 的主体）让 WITNESS_ACK 的外层引用与 Witness 已签名的内层引用发生**跨层分叉**；确保"被见证的 COMMIT"在内外两层是同一个对象。

### 9.3 镜像相等不能防止什么（明确声明）

- 不能证明 Witness 真实或未被攻陷；
- 不能把 Writer 签名当作 Witness 签名；
- 不能把 `confirmed_record_digest` 当作第二份独立确认；
- 不能用 digest 相等替代 COMMIT 结构、签名、摘要链、Schema、绑定、唯一性与 Trust Root 验证；
- 不能仅凭 WITNESS_ACK 存在推出 D-P3 已成立；
- 不提供 exactly-once 或业务副作用真实性保证；
- 不能证明 `witness_counter` 的全局单调性（依赖 Witness 持久化，`TODO`/`DEPLOY-UNKNOWN`）。

---

## 10. 与现有模块的接口边界

`PROPOSED` 责任划分，本阶段不实现：

| 模块 | 责任 | 明确不负责 |
|---|---|---|
| `iam_ccj.py` | CCJ 帧解析，产出 payload、`record_digest`、`payload_digest`、prev 链等帧级事实 | WITNESS_ACK 字段解析、镜像比较、签名与语义 |
| `iam_ccj_writer_signature.py` | Writer 外层帧签名验证 | 内层字段解析、镜像比较、counter 状态 |
| `iam_witness_receipt.py` | Receipt v2 严格解码与字段约束（含字段 9 = 32B） | 验签、COMMIT 比较、外层字段 |
| `iam_witness_receipt_verifier.py` | 内层 Witness 签名验证 | 外层镜像、COMMIT 语义 |
| `iam_witness_key_resolution.py` | Witness 身份/密钥/Trust Root 绑定 | 外层镜像、counter 状态 |
| `iam_witness_receipt_semantics.py`（B6-A） | 内层 Receipt → COMMIT → JointDecision 语义绑定 | 外层 `confirmed_record_digest`、counter 状态、CCJ 解析 |
| 后续 WITNESS_ACK integration layer（未实现） | 外层字段解析、三方镜像比较、引用顺序、整体验证编排 | 不重做 B6-A、不重做签名算法 |

约束（`PROPOSED`）：

- 不把全部逻辑塞进 B6-A；
- 不让 CCJ framing parser 承担 Witness 语义；
- 不让镜像层成为新的信任根或签名层。

---

## 11. 对 DEC01 / DEC02 / B6-C 的影响

### 11.1 DEC01

`VERIFIED` + `PROPOSED`：DEC01 的 COMMIT payload 字段模型不受影响。`confirmed_record_digest` 属 WITNESS_ACK 外层，不是 COMMIT payload 字段；DEC01 的 D2 决议、完整 JD 内嵌与 `joint_decision_digest` 逻辑比较值均不因 DEC03 改变。DEC03 不重开 DEC01。

### 11.2 DEC02

`VERIFIED` + `PROPOSED`：

- DEC02 T1（`tag(u8)‖len(u32be)‖value`）适用于 **COMMIT payload**；本 Dossier 不把它自动外推到 WITNESS_ACK 外层字段编码。
- WITNESS_ACK payload 的字段顺序、长度前缀、外层字段与内层 Receipt 原文字节的物理封装方式，**尚未由 DEC02 或任何已冻结规范定义**；R3.2.6 §6.5 只规定内容，不规定外层 TLV 细节。该物理编码列入 §12 `BLOCKED`。
- DEC03 只裁决逻辑镜像等式，不冻结 WITNESS_ACK 物理格式。

### 11.3 B6-C

`VERIFIED` + `PROPOSED`：

- B6-C 继续 `BLOCKED`；本 Dossier 不实现 COMMIT payload decoder，也不实现 WITNESS_ACK decoder。
- B6-C 可直接复用 B5 快照、B6-B JD 验证、Writer 验签与 CCJ parser；DEC03 的镜像层属于后续 WITNESS_ACK integration，不属于 B6-C 的 COMMIT payload 语义绑定。
- B6-C 不得输出 `VALID_COMMIT_PRESENT`；DEC03 同样不得把镜像通过当作最终授权。

---

## 12. 未解决事项与 BLOCKED

| # | 事项 | 状态 | 影响 |
|---|---|---|---|
| D1 | R3.2.6 §6.6 第 6 步未显式列入 `confirmed_record_digest` 镜像比较，需正式规范修订 | `BLOCKED` | 本 Dossier 只提出修订材料，不修改规范 |
| D2 | WITNESS_ACK payload 外层字段物理编码（顺序、长度前缀、与 Receipt 原文字节的封装）未定义 | `BLOCKED` | 无法实现 decoder；DEC02 不覆盖 |
| D3 | 建议错误码名称（`WITNESS_CONFIRMED_DIGEST_MISMATCH` 等）未冻结 | `PROPOSED` | 实现前需项目内决议 |
| D4 | R3.2.4 §4.1.2 "签名主体=见证服务" 与外层 Writer 签名的文字歧义 | `BLOCKED` | 需正式澄清；本 Dossier 按 R3.2.6 层次解释 |
| D5 | COMMIT 唯一性、候选与最终有效性依赖 R3.2.10-R1，当前无实现 | `TODO` | 镜像比较无法独立完成端到端验证 |
| D6 | Witness `witness_counter` 持久化与崩溃恢复 | `TODO` / `DEPLOY-UNKNOWN` | counter 单调性论证 `NOT_ESTABLISHED` |
| D7 | WITNESS_ACK 外层字段解析与三方镜像比较未实现 | `TODO` | 端到端验证 `NOT ESTABLISHED` |
| D8 | 无保留的真实 WITNESS_ACK E2E 产物 | `BLOCKED` | 不能宣称完整验证 |
| D9 | 测试 fixture 历史别名 `confirmed_record_digest` 指内层字段，易与本外层字段混淆 | `REPORTED` | 实现与审查时须按字段层级区分 |

---

## 13. 自检清单

```text
[REPORTED] 基线：parent=c3dab1a0...、tree=6dd6788c...、DEC02 REV2 blob=499ab736... 精确匹配。
[REPORTED] 文件范围：仅新增本 DEC03 Dossier；未修改任何 R3.2.x、DEC01/02/04、src/、tests/。
[REPORTED] 证据：R3.2.4 §4.1.2/§4.3.2、R3.2.6 §6.2–6.6/§11.1–11.3、R3.2.10 §1.2/§3、R3.2.10-R1 §2/§4/§5、DEC04 §4/§4.2/§9–12 均实读核对。
[REPORTED] 实现：B6-A 内层字段 9 绑定已实现；外层 confirmed_record_digest 仅存于文档；无 WITNESS_ACK decoder；CCJ parser 不判最终 COMMIT。
[REPORTED] 设计：三方镜像等式、验证顺序、12 个反例、错误优先级均标 PROPOSED；未写成已冻结规范。
[REPORTED] 身份：未把 Writer 签名等同 Witness 签名；未把镜像相等写成第二份独立确认；未宣称 D-P3、exactly-once 或业务副作用保证。
[REPORTED] 边界：未进入 DEC04 整合、未启动 B6-C、未实现 decoder、未修改 12 字段 Receipt。
[REPORTED] 标注：VERIFIED / REPORTED / PROPOSED / BLOCKED / TODO / DEPLOY-UNKNOWN 全程区分。
```

---

## 14. 最终状态

```text
DEC03_DOSSIER_READY_FOR_INDEPENDENT_REVIEW
```

该状态仅表示 DEC03 文稿已形成、可供独立审查；**不代表 DEC03 APPROVED 或镜像关系已冻结**，也不代表 WITNESS_ACK 端到端验证已实现。正式规范修订、WITNESS_ACK decoder 与 B6-C 继续 `BLOCKED`。完成后立即停止，等待独立审查。
