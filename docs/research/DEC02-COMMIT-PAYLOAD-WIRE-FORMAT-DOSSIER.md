# P2.5.1-R5.1.8 — DEC02 COMMIT Payload Physical Wire Format Decision Dossier

> 本 Dossier 是 **DEC02 协议决议材料**：把已审查的 DEC01 逻辑字段模型转换成唯一、确定、可复核的物理字节格式。
> 它不是实现任务、不是正式规范修订、不实现 payload decoder。
> 固定 parent：`af51b85cecf3c805e65a466b7c60333b630954c2`（DEC01 REV1）；目标状态：`DEC02_DOSSIER_READY_FOR_INDEPENDENT_REVIEW`。**不代表 DEC02 已批准或冻结**；不进入 DEC03 / B6-C。
> 唯一规范证据源：`da09731f45790ba15b53268ab7c41e8c9c51ff8f`；设计输入：DEC01 REV1（blob `b95d6dd...`）与 DEC04 REV2。
> 标注纪律：`VERIFIED` = 固定规范原文或可独立核验的远端证据；`REPORTED` = Workbuddy 本地检查/工作区报告；`PROPOSED` = 本 Dossier 候选设计；`BLOCKED` = 证据不足或仍未裁决。**不得把 `PROPOSED` 读作已冻结规范。**
> **边界声明**：COMMIT payload 是独立协议层。本 Dossier 不把 Receipt v2 或 JointDecision 自身的 TLV 规则直接当作 COMMIT 的规范来源；凡与二者相同的选择，均单独论证为独立决议，而非自动继承。

---

## 1. 任务范围与固定基线

| 项目 | 值 |
|---|---|
| 固定 parent | `af51b85cecf3c805e65a466b7c60333b630954c2`（commit，`cat-file -t`=commit） |
| parent tree | `4637a12e0c68c18228879ddcc3a651440ba0745c` |
| DEC01 REV1 | `docs/research/DEC01-COMMIT-PAYLOAD-SERIALIZATION-DOSSIER-REV1.md`，blob `b95d6dd23413178ca3fbd09e5bf2fed317f28d63`（在 parent 中精确匹配） |
| DEC04 REV2 设计输入 | `e807b96acb0b1a00fefc9071a864aef7c734db1e` |
| 规范证据固定提交 | `da09731f45790ba15b53268ab7c41e8c9c51ff8f`（commit） |
| 目标分支 | `p2-5-1-r5-1-8-dec02-payload-wire-format` |
| 目标 worktree | `D:/Research/online-agent-budget-lab-dec02-payload-wire-format` |
| 目标文件（唯一新增） | `docs/research/DEC02-COMMIT-PAYLOAD-WIRE-FORMAT-DOSSIER.md` |

`REPORTED`：Phase 0 八项门禁全部 PASS（发布仓/remote 身份、parent commit、tree、DEC01 REV1 blob、规范证据提交、目标本地/远端分支不存在（远端 API 404）、目标 worktree 路径不存在、既有 dirty 仅历史 locked `b1-1` 与 `AUTO_MERGE.lock` 只记录不触碰）。未使用当前 `main`（其为另一条 E1.9 工作线），直接从 DEC01 REV1 分出。

## 2. 规范证据清单（均为固定提交实读）

| 文件 | 章节/行号 | 要点 | 标注 |
|---|---|---|---|
| R3.2.4 | §4.1.1:130–148 | COMMIT 原始字段类型/必需性/约束/禁止字段；`activation_id` 1–128B；`joint_decision_digest`、`decided_by`、`key_id` 等 | `VERIFIED` |
| R3.2.4 | §5.1:338–345 | `payload_digest = H(DOMAIN_PAYLOAD || payload_bytes)` → `record_core` → `record_digest` → 签名，单向链 | `VERIFIED` |
| R3.2.4 | §5.3:368–380 | 域常量精确字节；`DOMAIN_PAYLOAD` = `IAM2-PAYLOAD-v1\0`（16B，含结尾 NUL）；升级需新常量并双版本并存 | `VERIFIED` |
| R3.2.4 | §5.5:396–400 | 57B 帧头、`record_length = 193 + payload_length`、`MAX_RECORD_LEN = 1048576`；扩容需协议版本升级 | `VERIFIED` |
| R3.2.6 | §7.2:342–363 | JD 16 字段（14 unsigned + 2 签名）；opaque UTF-8 1–128B；`uint16 BE` 表内表述 | `VERIFIED` |
| R3.2.6 | §7.3:365–382 | JD canonical：`tag(u8)||len(u32be)||value`；`jd_full_bytes` 构成；编码纪律（无 NUL、字段顺序 1→16、长度前缀 u32be） | `VERIFIED` |
| R3.2.6 | §7.4/§7.6/§7.7:384–429 | 完整 JD 双签名、key 守卫、§7.6 七项（6 操作项 + 第 7 项闭合证明）、COMMIT 携带完整 JD | `VERIFIED` |
| R3.2.6 | §10.1:627–636 | 五个域常量精确字节数：`DOMAIN_PAYLOAD`=16、`DOMAIN_RECORD`=15、`DOMAIN_SIGNATURE`=12、`DOMAIN_WITNESS_RECEIPT`=24、`DOMAIN_JOINT_DECISION`=23 | `VERIFIED` |
| R3.2.6 | §11.1/§11.2:650–673 | 派生 digest 不计入持久化输入字段；E3 顶层槽位含 `joint_decision`、计数 8/27/33/61 | `VERIFIED` |
| R3.2.7/8/9/10/10-R1 | 继承规则 | 完整 JD 携带、后选只读判定的继承约束 | `VERIFIED`，继承 |

## 3. 当前实现状态（只读复核）

`REPORTED`（父提交 worktree 实读）：

| 能力 | 文件 | 现状 | 标注 |
|---|---|---|---|
| CCJ 物理帧解析 | `src/online_budget/iam_ccj.py`（471 行） | 已实现物理帧解析 + 候选清点；**不是** COMMIT payload decoder | `REPORTED` |
| Writer 外层签名 | `src/online_budget/iam_ccj_writer_signature.py`（330 行） | 已实现帧尾 Ed25519 验签 | `REPORTED` |
| JD 编解码/双验签 | `src/online_budget/iam_joint_decision.py`（649 行） | B6-B 完整 JD canonical 编解码与双签名验证 | `REPORTED` |
| Trust Root 校验 | `src/online_budget/iam_trust_root_keys.py`（445 行） | `_require_nonempty_str`（:189）：身份字符串仅"非空 str"约束，**无 128B 上限、无 NUL/UTF-8 字节检查** | `REPORTED` |
| Witness Receipt | `src/online_budget/iam_witness_receipt.py`（365 行） | Receipt v2 独立 TLV 编解码 | `REPORTED` |
| JD golden vector | `tests/test_iam_joint_decision.py` B6-B.1（:315–445） | 独立 golden：unsigned 240B、full 378B、digest `0777c1ba...` | `REPORTED` |

**明确区分**：CCJ frame parser ≠ COMMIT payload decoder（不存在）≠ JointDecision decoder ≠ JointDecision signature verifier ≠ 最终 COMMIT validity。本 Dossier 不把已有 frame parser 描述成已实现 payload decoder；全 `src` 未见 COMMIT payload decoder（与 DEC01 REV1 §1.2 一致）。

## 4. 外层 TLV 结构候选比较（DEC02-A）

### 4.1 候选

| 候选 | 结构 | 结论 |
|---|---|---|
| **T1（推荐）** | `tag(uint8) || length(uint32 BE) || value(length B)` | `PROPOSED` 推荐 |
| T2 | `tag(uint8) || length(uint16 BE) || value` | 拒绝：uint16 上限 65535 < payload 最大 1,048,383B |
| T3 | 定长槽位（无 length） | 拒绝：`activation_id` 变长、JD 变长，无法定长；违反"每字段携带 length" |
| T4 | 无长度 TLV + 分隔符 | 拒绝：value 可含任意字节（摘要/签名），分隔符不安全；无确定性边界 |

### 4.2 独立论证（不依赖 JD/Receipt）

- `VERIFIED` 13 个逻辑字段槽位（DEC01 REV1 §6；R3.2.4 §4.1.1:134–145），`uint8` tag 可表达 0–255，覆盖 1–13 且留扩展空间（v1 不使用）→ 足够。
- `VERIFIED` R3.2.4 §5.5:398 + §5.4:390：payload 最大合法长度 = `MAX_RECORD_LEN − 193` = `1,048,576 − 193` = **1,048,383B**（`0xFFFF3`）。uint16 上限 65,535 < 1,048,383 → `uint16` length 不足；`uint32 BE` 上限 4,294,967,295 > 1,048,383 → 足够。这是从 CCJ 帧上限独立推导，不是因为 JD 用了 u32be 才选它。
- `PROPOSED` length 只计 value 字节数，不含 tag(1B)+length(4B)；每个字段（含定长字段）均携带 length；decoder 对定长字段检查 length 精确匹配。
- `PROPOSED` payload 不含字段数量前缀、不含终止符、不含第二套校验和；完整消费后不允许尾随字节。
- `PROPOSED` 与 JD 内层 TLV 采用相同 `tag(u8)||len(u32be)` 形式，是**本层独立决议后**与 JD 相符（两者都面对变长 value 且需覆盖 1 KiB 量级），**不是**从 JD 自动继承。Receipt v2 的 tag/length 规则亦不作为 COMMIT 依据。

`PROPOSED` 决议：采用 T1。

## 5. Tag 分配表（DEC02-B）

按 DEC01 REV1 §6 字段顺序固定分配，13 个逻辑槽位一一对应：

| Tag | 字段 | Value 编码 | 字节长度 | 标注 |
|---|---|---|---|---|
| 1 | `activation_id` | UTF-8 原始字节 | 1–128 | `PROPOSED`（约束来自 R3.2.4 §4.1.1:134 `VERIFIED`） |
| 2 | `activation_sequence` | uint64 BE | 8 | `PROPOSED` |
| 3 | `config_version` | uint64 BE | 8 | `PROPOSED` |
| 4 | `service_config_digest` | raw SHA-256 | 32 | `PROPOSED` |
| 5 | `executor_config_digest` | raw SHA-256 | 32 | `PROPOSED` |
| 6 | `manifest_digest` | raw SHA-256 | 32 | `PROPOSED` |
| 7 | `joint_decision` | 完整 `jd_full_bytes` | 变长（见 §7） | `PROPOSED` |
| 8 | `decided_by` | UTF-8 原始字节 | 见 §6.2（不假设 128 上限） | `PROPOSED` |
| 9 | `key_id` | UTF-8 原始字节 | 见 §6.2（不假设 128 上限） | `PROPOSED` |
| 10 | `not_before` | int64 BE（signed two's complement） | 8 | `PROPOSED` |
| 11 | `expiry` | int64 BE | 8 | `PROPOSED` |
| 12 | `revocation_epoch` | uint64 BE（恒在，缺省 0） | 8 | `PROPOSED`（DEC01 REV1 固定输入） |
| 13 | `durability_level` | uint8 enum | 1 | `PROPOSED`（值域 0–4，R3.2.4 §4.1.1:145） |

规则（`PROPOSED`）：

- v1 中 tag 1–13 各出现一次，无空洞、无错位；tag 0 与 14–255 为未知 tag。
- 未知 tag 一律 fail closed；v1 无静默扩展区、无第 14 字段。
- `joint_decision_digest` **不分配独立 tag**（DEC01 D2 固定输入，不重开）。
- `sequence`、`epoch` 不进入 payload（帧头/E2 层，DEC01 REV1 固定输入）。
- 未来扩展必须走明确协议版本升级（§10），不得让旧 decoder 忽略新字段。

## 6. 13 个字段 Value 精确编码（DEC02-C）

### 6.1 编码总表

| Tag | 字段 | 类型 | 长度 | 字节序/编码 | decoder 长度检查 | canonical 规则 |
|---|---|---|---|---|---|---|
| 1 | `activation_id` | opaque UTF-8 | 1–128B | 严格 UTF-8 原始字节 | length ∈ [1,128] | 精确字节相等；不归一化、不转大小写 |
| 2 | `activation_sequence` | uint64 BE | 8 | big-endian 无符号 | length == 8 | 数值递增（阶段 6 单调） |
| 3 | `config_version` | uint64 BE | 8 | big-endian 无符号 | length == 8 | ≥ `min_base` |
| 4 | `service_config_digest` | raw32 | 32 | 原始字节 | length == 32 | 完整原始字节相等，非 hex/Base64 |
| 5 | `executor_config_digest` | raw32 | 32 | 原始字节 | length == 32 | 同上 |
| 6 | `manifest_digest` | raw32 | 32 | 原始字节 | length == 32 | 同上 |
| 7 | `joint_decision` | 完整 JD bytes | 变长 | B6-B `jd_full_bytes` 原样 | length == 实际 JD 长度（见 §7） | 不重编码、不拆分签名 |
| 8 | `decided_by` | opaque UTF-8 | 见 §6.2 | 严格 UTF-8 原始字节 | 见 §6.2 | 精确字节相等；不归一化 |
| 9 | `key_id` | opaque UTF-8 | 见 §6.2 | 严格 UTF-8 原始字节 | 见 §6.2 | 精确字节相等；只作守卫不查公钥 |
| 10 | `not_before` | int64 BE | 8 | signed two's complement，big-endian | length == 8 | `not_before < expiry` |
| 11 | `expiry` | int64 BE | 8 | 同上 | length == 8 | 同上 |
| 12 | `revocation_epoch` | uint64 BE | 8 | 无符号 big-endian | length == 8 且恒在 | 缺省写 0；不做"缺失≡0" |
| 13 | `durability_level` | uint8 enum | 1 | 无符号 1 字节 | length == 1 且值 ∈ 0–4 | 声明值，非持久性证明 |

### 6.2 字符串约束的关键边界（任务包特别要求）

- `VERIFIED` `activation_id` 沿用 R3.2.4 §4.1.1:134 的 1–128 字节约束。
- `REPORTED` `decided_by` / `key_id`：R3.2.4 §4.1.1:141–142 只写 `string` / `string 信任根已知 key`，**未给出 1–128 字节上限**；现有 Trust Root validator `iam_trust_root_keys.py:189` 的 `_require_nonempty_str` 只检查"非空 str"，无 128B 上限、无 NUL 检查、无 UTF-8 字节层检查。
- `PROPOSED` **不得**给 `decided_by`/`key_id` 凭空加 1–128B 上限；v1 采用"非空 + 严格 UTF-8 可解码 + 长度不超过该字段所在 TLV 的 uint32 length 与 payload 剩余空间"的最小约束。是否引入具体上限属 `BLOCKED`，须由协议决议给出依据，不得由本 Dossier 发明。
- `PROPOSED` **不得**从 JD 的 NUL 限制（R3.2.6 §7.3:381 `opaque UTF-8 无 NUL`）自动推导 COMMIT 顶层字符串也禁止 NUL。JD 规则只约束 JD 内部字段；COMMIT 顶层 `decided_by`/`key_id` 的 NUL 策略须按 COMMIT 规范与 Trust Root validator 单独论证。当前证据不足以唯一确定 → `BLOCKED`（列出选项：允许 NUL 作为普通字节 / 禁止 NUL；本 Dossier 不擅自选）。
- `PROPOSED` 严格区分 **UTF-8 字节长度**与 **Unicode 字符数量**：length 计的是 UTF-8 编码后的字节数，不是码点数；decoder 按字节检查，不做字符计数。
- `PROPOSED` 不执行任何 Unicode normalization（NFC/NFD/NFKC/NFKD）；字符串按原始字节精确比较，禁止隐式归一化。
- `VERIFIED` int64 BE 采用 signed two's complement：范围 −2^63..2^63−1；负数最高位为 1；`not_before`/`expiry` 为 Unix 秒（本 Dossier 不限制其必须非负，仅保留 `not_before < expiry` 与有效期门控，与 §4.1.1:143 一致）。

## 7. 完整 JD 内嵌边界（DEC02-D）

- `PROPOSED` tag 7 的 value **必须**是 B6-B `encode_joint_decision_v1()` 输出的完整 `jd_full_bytes`（R3.2.6 §7.3:375–377）。
- `PROPOSED` 外层 TLV length 直接描述整个 `jd_full_bytes` 长度；**不再**额外嵌套一层自定义 length；不拆分两份签名；不重排/重编码 JD 内部字段；不改变 JD 内部 1→16 顺序。
- `PROPOSED` 外层 length 与 JD 内部 TLV length 是**两个独立层级**：外层只负责定位与完整提取 value；内部字段解析、双签名验证、canonical 重编码一致性由 B6-B 负责（§7.2/§7.3）。
- `VERIFIED` 推导 JD 合理最大长度（从 R3.2.6 §7.2 字段约束 + §7.3 编码纪律）：
  - unsigned 14 字段 TLV 开销 = `14 × 5 = 70`B；
  - unsigned value 最大：7 个 opaque（字段 2/3/9/10/11/12/13，各 ≤128B）= 896B，其余定长（字段 1:1、4:8、5:8、6:32、7:32、8:32、14:1）= 114B，合计 1010B；
  - `jd_unsigned_bytes` 最大 = 70 + 1010 = **1080B**；
  - 两个签名 TLV = `2 × (5 + 64)` = 138B；
  - `jd_full_bytes` 最大 = 1080 + 138 = **1218B**。
- `PROPOSED` decoder 先校验外层 tag 7 length ≤ 1218B（独立上限），再提取完整 value 交 B6-B；外层最大 payload 长度 **不得**误当作 JD 自身长度。fixture 中 378B 在范围内。

## 8. 长度与边界规则（DEC02-E）

`VERIFIED` 基础：`MAX_RECORD_LEN = 1,048,576`（R3.2.4 §5.4:390）、`record_length = 193 + payload_length`（§5.5:398）。

`PROPOSED` 推导与规则：

- payload 最大合法长度 = `1,048,576 − 193` = **1,048,383B**（`0xFFFF3`）。
- 每个 TLV：解析 length 后，先检查 `length ≤ 剩余 payload 字节数` 再切片/分配，防止整数溢出与越界；uint32 解析用无符号 64 位中间量比较，避免加法溢出。
- 定长字段（tag 2/3/4/5/6/10/11/12/13）length 必须精确匹配；不符 → fail closed。
- tag 7（JD）value 必须完整、不截断，且 ≤ 1218B（§7）；长度不符 → fail closed。
- 完整消费 13 个 TLV 后必须恰好到达 payload 末尾；任何尾随字节 → fail closed。
- 空 payload（长度 0）不可能是合法 COMMIT → fail closed。
- 不改变帧头、帧长公式、`MAX_RECORD_LEN` 或帧级摘要链（DEC01 E 固定输入）。

## 9. Canonical 顺序与失败语义（DEC02-F）

`PROPOSED` 唯一 canonical 顺序：`tag 1 → 2 → … → 13`，严格递增、各一次。

必须 fail closed 的底层 payload 结构错误（建立明确分类，**不**与 JD 双签名失败 / Trust Root 失败 / COMMIT 语义绑定失败混为一类）：

| 类别 | 情形 |
|---|---|
| PAYLOAD_STRUCTURE | 缺失字段、重复 tag、乱序 tag、未知 tag（0 或 14–255）、截断 tag/length/value、length 超出剩余 payload、尾随字节、空 payload |
| PAYLOAD_FIELD_LENGTH | 定长字段 length 不符、JD value 长度 0 或 >1218B、字符串 length 违反各自约束 |
| PAYLOAD_VALUE_ENCODING | 非法 UTF-8、非法 enum（durability_level ∉ 0–4）、非法数值范围 |
| PAYLOAD_CANONICAL | `revocation_epoch` 缺失（DEC01 REV1 固定：拒绝"缺失≡0"）、重复或替代 `joint_decision`、以 digest 冒充 JD 对象 |

明确分离（不并入上述 TLV 结构错误）：JD 双签名失败（B6-B）、Trust Root 校验失败（iam_trust_root_keys）、§7.6 COMMIT 语义绑定失败（DEC04 REV2）。底层错误码的具体命名留 B6-C 实现与本阶段之后的决议，本 Dossier 只给分类。

## 10. Payload 版本分派（DEC02-G）

- `VERIFIED` R3.2.4 §5.3:378–380：域常量随版本，v1 固定；升级（如 v2）必须定义新域常量字节值，且旧域常量仍可验证旧帧（双版本并存，不覆盖）。
- `PROPOSED` v1 payload 的分派关系：CCJ frame version `0x0002`（R3.2.4 §5.5:398）+ frame type = COMMIT + `DOMAIN_PAYLOAD`=`IAM2-PAYLOAD-v1\0` 三者共同确定"当前 payload 为 §4–§9 的 T1 格式"。payload 本身**不携带版本号字段**（不新增第 14 字段）；版本由帧头与域常量承载。
- `PROPOSED` 未来格式不兼容时必须定义新 `DOMAIN_PAYLOAD` 常量与新帧版本；旧格式验证路径保留，不得覆盖旧版本语义。
- `BLOCKED`：R3.2.4 §5.3 只规定"域常量随版本、双版本并存"，未明确规定"frame version → payload 格式"的逐版本映射表。本 Dossier 给出上述候选分派关系（`PROPOSED`），但不伪造为已冻结规范；若协议负责人掌握更具体的版本映射规范，应以其为准并勘误。

## 11. Golden Payload Fixture（独立构造）

### 11.1 构造纪律

- 复用 B6-B.1 独立 golden JD：`jd_full_bytes` 长度 **378B**、`jd_unsigned_bytes` 长度 **240B**、`joint_decision_digest`=`0777c1ba3b1176fb1dee7877cafb5451cb4c2590f8e55bc420b10760c1bfb980`。该 golden 来自 `tests/test_iam_joint_decision.py:315–445`，是测试自有的独立字节常量（非生产编码产物）。
- `REPORTED` 本 fixture 由 Workbuddy 用**仅 `struct` + `hashlib`** 的独立脚本从字段原始输入构造：13 个 TLV 用独立 `tlv(tag, value) = pack('B',tag)+pack('>I',len(value))+value`；**未调用**任何生产 encoder、未导入 `iam_joint_decision`/`iam_ccj`、未调用任何未来 COMMIT payload encoder。脚本只读了 golden hex 常量与任务包给定字段输入。
- 摘要按 `SHA256(DOMAIN_PAYLOAD || payload)` 计算，`DOMAIN_PAYLOAD` = `IAM2-PAYLOAD-v1\0`（16B，`63 6d ... 00`，§5.3:374 / §10.1:631 `VERIFIED`）。

### 11.2 字段输入

| Tag | 字段 | 输入值 |
|---|---|---|
| 1 | `activation_id` | `activation-0001`（UTF-8，15B） |
| 2 | `activation_sequence` | 7 → `00 00 00 00 00 00 00 07` |
| 3 | `config_version` | 42 → `00 00 00 00 00 00 00 2a` |
| 4 | `service_config_digest` | `bytes(0..31)` |
| 5 | `executor_config_digest` | `bytes(32..63)` |
| 6 | `manifest_digest` | `bytes(64..95)` |
| 7 | `joint_decision` | 完整 378B golden `jd_full_bytes` |
| 8 | `decided_by` | `decider-1`（UTF-8，9B） |
| 9 | `key_id` | `act-1`（UTF-8，5B） |
| 10 | `not_before` | 1,700,000,000 → `00 00 00 00 65 53 f1 00` |
| 11 | `expiry` | 1,800,000,000 → `00 00 00 00 6b 49 d2 00` |
| 12 | `revocation_epoch` | 0 → `00 00 00 00 00 00 00 00` |
| 13 | `durability_level` | 2 → `02` |

### 11.3 每个 TLV 的 tag / length / value

| Tag | length | value（hex，长值截断显示） |
|---|---|---|
| 1 | 15 | `61637469766174696f6e2d30303031` |
| 2 | 8 | `0000000000000007` |
| 3 | 8 | `000000000000002a` |
| 4 | 32 | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| 5 | 32 | `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` |
| 6 | 32 | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` |
| 7 | 378 | `01000000010102000000076a642d3030…`（完整见 11.4；内部字段 6/7/8 = tag 4/5/6 的 digest，交叉绑定自洽） |
| 8 | 9 | `646563696465722d31` |
| 9 | 5 | `6163742d31` |
| 10 | 8 | `000000006553f100` |
| 11 | 8 | `000000006b49d200` |
| 12 | 8 | `0000000000000000` |
| 13 | 1 | `02` |

顶层 TLV 总开销 = `13 × 5 = 65`B；value 总和 = 544B（含 tag 7 的 378B JD）；payload = 65 + 544 = **609B**。

### 11.4 完整 payload hex（609B / 1218 hex chars）

```
010000000f61637469766174696f6e2d30303031020000000800000000000000070300000008000000000000002a0400000020000102030405060708090a0b0c
0d0e0f101112131415161718191a1b1c1d1e1f0500000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0600000020404142
434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f070000017a01000000010102000000076a642d30303031030000000f61637469766174
696f6e2d30303031040000000800000000000000070500000008000000000000002a0600000020000102030405060708090a0b0c0d0e0f101112131415161718
191a1b1c1d1e1f0700000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0800000020404142434445464748494a4b4c4d4e
4f505152535455565758595a5b5c5d5e5f0900000008706f6c6963792d310a000000076163746f722d310b000000056163742d310c0000000964656369646572
2d310d000000056465632d310e00000001010f00000040b4f8ea01800903488e5b3d261578ef76290ecd510f347623a3065b52eaa3ccca4723372f2842c79d30
aafd0a9c3eaa309eb585e8198bddaf8c3b26c55ae56b0d10000000409ccf75fccb3a010661de2d8cd922df1a5c4db2fc8457072ebfc20f6edf69508aab18cc12
058b5e543f7e452ed807f65633f8d41c0e549d6016c7f74463e0a30e0800000009646563696465722d3109000000056163742d310a00000008000000006553f1
000b00000008000000006b49d2000c0000000800000000000000000d0000000102
```

### 11.5 交叉核对结果

| 项目 | 独立计算值 | 用户给定预期 | 结果 |
|---|---|---|---|
| `jd_full_bytes` 长度 | 378B | 378B | `REPORTED` 一致 |
| payload 总长度 | 609B | 609B | `REPORTED` 一致 |
| `payload_digest` | `e7fc0f8513dc9f4b1e642c9bc11c08110fbed7db15003302cd67a4469e6afe9a` | 同值 | `REPORTED` 一致 |

**边界声明**：此 fixture 只验证 T1 候选格式的物理编码与摘要链，**不代表最终 COMMIT 语义或授权有效性**；它不调用 B6-B 验签、不做 §7.6 语义绑定、不判定 `VALID_COMMIT_PRESENT`。该 fixture 是本 Dossier 的候选交叉校验（`PROPOSED` 格式下的独立计算），不是已冻结的规范 fixture。未修改 B6-B golden vector 测试或任何现有测试文件。

## 12. 安全性质与错误分类（验收重点回应）

1. **字段映射唯一性（验收点 1）**：13 个 tag 与 DEC01 REV1 §6 的 13 个逻辑槽位一一对应；D2 删除的 `joint_decision_digest` 无 tag，未产生 tag 空洞（1–13 连续）或字段错位（顺序与 §6 完全一致）；tag 7 唯一承载完整 JD。
2. **嵌套 JD 边界（验收点 2）**：外层 length 只定位完整 `jd_full_bytes`（§7）；内部 TLV 与双签名由 B6-B 负责；两层 length 独立，无二次包装、无签名拆分。
3. **字符串与长度限制（验收点 3）**：`activation_id` 1–128B 有据（R3.2.4 §4.1.1:134）；`decided_by`/`key_id` 不假设 128 上限、不自动继承 JD 的 NUL 限制、不隐式归一化（§6.2）；证据不足处标 `BLOCKED`，未悄悄扩大或缩小限制。
4. **Golden Vector 独立性（验收点 4）**：fixture 用独立脚本 + golden hex 常量构造，未调用任何待实现/现有 encoder 自证（§11.1）；长度与摘要均与用户给定预期交叉核对一致。
5. **确定性**：唯一 canonical 顺序 + 唯一 `revocation_epoch` 表示 + 拒绝尾随字节 → 相同逻辑状态唯一 `payload_bytes` → `payload_digest`/`record_digest` 确定可重算。
6. **错误分类隔离**：底层 TLV 结构错误与 JD 双签名 / Trust Root / 语义绑定失败分离（§9），避免把密码学失败误报为结构错误。

## 13. DEC01 / DEC03 / B6-C 边界

- DEC01 的方案 A、D2、完整 JD 内嵌、`key_id`/`decided_by` 守卫、`revocation_epoch` 显式编码均为固定输入，本 Dossier 未重开。
- DEC03 仍只负责镜像等式，本 Dossier 未替其裁决；仅确保 payload 不含镜像字段。
- B6-C 未启动：未实现 payload decoder、未改 CCJ frame parser、未改任何 `src`/测试文件。
- 未修改 R3.2.x 规范、DEC01 REV0/REV1、DEC04 REV1/REV2。

## 14. 未解决问题与风险

| 编号 | 事项 | 状态 | 影响 |
|---|---|---|---|
| D-1 | `decided_by`/`key_id` 是否有字节上限、是否禁 NUL | `BLOCKED` | 规范与现有 validator 均无明确上限；本 Dossier 不加限制、不改 NUL 策略，待协议决议给依据 |
| D-2 | frame version → payload 格式逐版本映射表 | `BLOCKED`（候选 `PROPOSED` §10） | R3.2.4 §5.3 仅规定域常量随版本；具体映射未见规范，待勘误 |
| D-3 | T1 候选格式与 fixture 尚未经独立审查与协议负责人决议 | `PROPOSED` | 不得声称 DEC02 APPROVED 或格式已冻结 |
| D-4 | R3.2.4 §5.3:374–376 域常量括注字节数 16/16/13 与 R3.2.6 §10.1 的 16/15/12 文本差异 | `VERIFIED`（差异）/ 非协议歧义 | hex 字节相同，`DOMAIN_PAYLOAD` 两处均为 16B；DEC01 REV1 R-2 已记录，留规范勘误协调 |

## 15. 最终推荐决议

```text
[PROPOSED] DEC02-A：外层 TLV = tag(uint8) || length(uint32 BE) || value；length 只计 value；每字段携带 length；无数量前缀/终止符/二次校验；无尾随字节。
[PROPOSED] DEC02-B：tag 1–13 按 DEC01 REV1 §6 顺序一一对应；tag 0/14–255 未知→fail closed；无第 14 字段；digest 无独立 tag。
[PROPOSED] DEC02-C：value 编码见 §6；activation_id 1–128B；decided_by/key_id 不假设 128 上限、不归一化、NUL 策略 BLOCKED；int64 BE signed；revocation_epoch 恒 8B 缺省 0；摘要 raw32B。
[PROPOSED] DEC02-D：tag 7 = B6-B 完整 jd_full_bytes 原样；外层 length 直接描述 JD 长度、无二次包装；JD 内部交 B6-B；JD full 最大 1218B。
[PROPOSED] DEC02-E：payload 最大 1,048,383B；先查 length 再切片；定长精确匹配；拒尾随字节与空 payload；帧级不变。
[PROPOSED] DEC02-F：canonical 顺序 tag 1→13；底层错误四类隔离，不与 JD 双签/TrustRoot/语义绑定失败混类。
[PROPOSED] DEC02-G：v1 由 frame version + type + DOMAIN_PAYLOAD 分派，payload 不携带版本号字段；升级走新域常量并双版本并存；逐版本映射表 BLOCKED。
[PROPOSED] Golden Fixture：609B payload，payload_digest=e7fc0f85...；独立构造，仅验证物理编码，不代表 COMMIT 语义/授权。
[BLOCKED]  D-1 字符串上限/NUL、D-2 版本映射、D-3 本决议待审查、D-4 文本差异勘误。
```

## 16. 自检

```text
[REPORTED] 基线检查：parent=af51b85...、tree=4637a12e...、DEC01 REV1 blob=b95d6dd... 全部精确匹配；未用 main 作基线。
[REPORTED] 文件范围检查：仅新增本 Dossier；未改任何规范/src/tests/B1–B6-B.1 文件。
[REPORTED] 规范原文检查：§2 所列行号均从固定提交 da09731 实读；DOMAIN_PAYLOAD 16B 含 NUL 经 §5.3:374 与 §10.1:631 双处确认。
[REPORTED] 独立构造检查：fixture 仅用 struct/hashlib + golden hex 常量；未导入生产模块、未调用 COMMIT encoder；609B 与 e7fc0f85... 与预期一致。
[REPORTED] 边界检查：DEC01 方案 A/D2/JD 内嵌/key 守卫/revocation_epoch 显式编码未重开；DEC03/B6-C 未进入；未实现 decoder。
[REPORTED] 标注检查：推荐项均标 PROPOSED；字符串上限/版本映射/待审状态如实标 BLOCKED；未把 PROPOSED 写成冻结规范。
[REPORTED] 字符串边界检查：activation_id 1–128B 有据；decided_by/key_id 未加 128 上限、未自动继承 JD NUL 规则、未隐式归一化。
```

## 17. 最终状态

```text
DEC02_DOSSIER_READY_FOR_INDEPENDENT_REVIEW
```

该状态仅表示 Dossier 已形成、可供独立审查；**不代表 DEC02 APPROVED 或物理格式已冻结**。DEC03 / B6-C 继续 `BLOCKED`，正式规范冻结尚未发生。

---
