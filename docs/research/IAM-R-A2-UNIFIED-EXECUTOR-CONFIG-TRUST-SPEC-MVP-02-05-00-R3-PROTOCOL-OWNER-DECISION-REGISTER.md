# IAM-R-A2 Unified Executor Config Trust — MVP-02-05-00-R3

# Protocol Owner Decision Register

> **文档性质：协议裁决清单（Decision Register），不是冻结协议规范。** 本文件把 MVP-02-05-00-R2.1 证据审查后仍未解决的协议歧义整理为可由协议维护者逐项回答的工程问题。
>
> 本阶段**未修改** R1 / R2 / R2.1 历史审计文档、未修改 R3.2.x 原始协议规范、未修改任何 Rust/Python 实现与测试、未新增编码器/解码器/验证器、未创建协议 fixture、**未启动 MVP-02-05-01**。
>
> 所有 `OPEN` / `BLOCKED` 项在本阶段**均未被裁决为 `RESOLVED`**。本文不推断 JSON、TLV 或任何其他格式为最终方案，不预设 `confirmed_record_digest` 与内层字段 9 是否相等。

---

## 0. 阅读指引

### 0.1 状态取值（仅限三种）

| 状态 | 含义 |
|---|---|
| `OPEN` | 问题已经明确，但尚未裁决。 |
| `BLOCKED` | 缺少规范维护者决定，不能安全实现。 |
| `RESOLVED` | 已有可核验的正式裁决证据。本阶段**没有**任何项为 `RESOLVED`。 |

### 0.2 证据分级

| 等级 | 含义 |
|---|---|
| `SRC` | 历史规范原文或当前源码直接定义（含 Git 提交事实）。 |
| `ARCH` | 由明确规则推导出的架构结论或字节计算。 |
| `TEST` | 现有测试源码明确覆盖。 |
| `TEST-RUN` | 实际运行测试的记录。本阶段**无**。 |
| `UNKNOWN` | 冻结语料无法确定。 |
| `TODO` | 需要规范维护者裁决或未来实现。 |

### 0.3 本文与 R2.1 的关系

R2.1（`b66595c9…`）是**证据审查报告**；本文是**裁决输入清单**。本文回到 R3.2.4 / R3.2.5–R3.2.8 / R3.2.9 原文与当前源码、测试重新核对，不只引用 R2.1 的结论性摘要。R2.1 的三个 HOLD 在本文中被展开为 DEC-01（对应 HOLD-1）、DEC-02（对应 HOLD-2）、DEC-03（对应 HOLD-3 的未决部分）；E3 持久化映射另立 DEC-04。

---

## 1. 固定基线与 Git 事实

| 项 | 值 |
|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 固定 parent SHA | `b66595c9ecde2fce552174170a82c207a5ab8013` |
| parent 提交 | `docs(iam): R2.1 correct payload layer and HOLD-1 evidence scope` |
| parent 的 parent | `340e91d2551d3d3332d17e0a9f9756bf6be5478f`（R2） |
| 目标分支 | `iam-mvp-02-05-00-r3-protocol-decision-register` |
| 目标 worktree | `D:\Research\online-agent-budget-lab-iam-mvp-02-05-00-r3` |
| 唯一目标文件 | `docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-MVP-02-05-00-R3-PROTOCOL-OWNER-DECISION-REGISTER.md` |

历史审计链：`e2382d6f…`（R1）→ `340e91d2…`（R2）→ `b66595c9…`（R2.1）→ 本文（R3，同一仓库新分支）。

---

## 2. 回原文核对的证据清单

### 2.1 规范原文（逐条可定位）

| 编号 | 原文位置 | 原文要点（复核摘录） | 用于 |
|---|---|---|---|
| E-01 | R3.2.4 §4.1.2 L152–161 | type 2 = WITNESS_ACK 的 4 个必需 payload 逻辑字段：`external_witness_id`(string)、`witness_counter`(uint64 BE)、`witness_receipt`(bytes，长度前缀，≤4096)、`confirmed_record_digest`(raw SHA-256)；`activation_id`/`activation_sequence`/`config_version`/配置摘要**禁止**；未知字段 `UNKNOWN_FIELD`。 | DEC-01 / DEC-04 |
| E-02 | R3.2.4 §4.3.2 L285–295 | `validate_witness_ack_frame`：必需字段缺失 → `MISSING_WITNESS_FIELD`；禁止字段 → `FORBIDDEN_CONFIG_FIELD_IN_WITNESS`；`witness_receipt` 长度 ≤4096 否则 `WITNESS_RECEIPT_TOO_LARGE`；`confirmed_record_digest` 必须命中前序已验证 COMMIT 的 `record_digest`，否则 `WITNESS_DANGLING_REFERENCE` / `WITNESS_REFERENCE_OUT_OF_ORDER`。 | DEC-01 / DEC-03 |
| E-03 | R3.2.5 §6.2 L244–268 | 10 字段 WitnessReceipt；字段表对 `witness_id`/`witness_key_id`/`activation_id` 写 `opaque UTF-8，长度前缀 uint16 BE`；canonical 规则 #1 L263 写 `tag(uint8,1..9) || length(uint32 BE, 4 字节) || value`；#2 L264 写 `value` 为 UTF-8 字节、其余字段 `length` 固定。 | DEC-02 |
| E-04 | R3.2.5 §6.3 L272 | payload 含 Receipt 的**原文字节**（长度前缀 + 10 字段规范化对象）以及 3 个外层字段。 | DEC-01 |
| E-05 | R3.2.6 §6.2 L243–267 | 12 字段（11 unsigned + 1 签名）；字段 2/3/4/5 写 `opaque UTF-8，长度前缀 uint16 BE`；L262 写 `tag(uint8,1..11)||length(uint32 BE,4)||value`；L263 明确 `value` 为 UTF-8 字节、`uint8=1`/`uint64=8`/digest=32；L265 给出 `witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)`。 | DEC-02 |
| E-06 | R3.2.6 §6.4 L288–302 | `external_witness_map` 单射；字段 3 → 字段 2、字段 4 ∈ `witness_keys[字段2]`；三者均由内层签名或信任根校验。 | DEC-04 |
| E-07 | R3.2.6 §6.5 L304–309 | L306：`WITNESS_ACK` 物理帧由 Writer 编码，payload 含 Witness Receipt 的**原文字节**（12 字段的规范化对象）以及外层镜像 `external_witness_id`、`witness_counter`、`confirmed_record_digest`；L309：Writer 只能**原样嵌入**，外层镜像字段必须与内层对应值逐字节相等。 | DEC-01 / DEC-03 / DEC-04 |
| E-08 | R3.2.6 §6.6 L311–320 | 验签顺序 1–8；L318 步骤 6 显式列出需逐字节相等的外层镜像**只有** `external_witness_id` 和 `witness_counter`（对应内层字段 3、8）。 | DEC-03 / DEC-04 |
| E-09 | R3.2.7 §6.2 L245–273、R3.2.8 §6.2 L251–279 | 与 E-05 同构：字段表 `uint16 BE` 与 canonical 规则 `uint32 BE` 同节并存；12 字段结构保留。 | DEC-02 |
| E-10 | R3.2.9 §6.2 L227–230 | 12 字段压缩为一行描述；L230 仍为 `len(u32be)` 公式；此版本字段表**不再**逐项标注 `uint16 BE`。 | DEC-02 |
| E-11 | R3.2.9 §6.5 L238–239、§6.6 L241–242 | 泛化表述：Writer 只原样嵌入已签名部分，外层镜像须与内层逐字节相等；验签顺序为通用 8 步，未逐字段点名。 | DEC-03 |
| E-12 | R3.2.9 §10.1 L633–643 | `DOMAIN_WITNESS_RECEIPT` = `IAM2-WITNESS-RECEIPT-v1\0`，hex `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00`，24 字节，v1 固定。 | DEC-02（签名输入） |
| E-13 | R3.2.9 §11.2 L665–679 | E3 Commit/Witness 为 **8 字段**：`commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level`；WitnessReceipt 列为 L2 对象（12 字段）。 | DEC-04 |
| E-14 | R3.2.4 §12.2 L787–794、§12.3 L811 | 同属 E3 的 8 字段表，但第 8 个字段写 `joint_decision_digest`（不是 `joint_decision` 对象）；L787 将 `commit_record_digest` 标为"不可变派生（帧计算）"；`durability_level` 在 L794 标为"是（payload）"。 | DEC-04 |
| E-15 | R3.2.4 §4.1.1 L131–145、§4.3.1 L271–283 | `durability_level` 是 **COMMIT payload** 的必需 uint8 enum 字段（0–4），其签名主体为激活主体；不在 WITNESS_ACK 4 字段中。 | DEC-04 |
| E-16 | R3.2.9 §7.2 L283、§7.3 L286–290、L303 | JointDecision 是独立 L2 对象（16 字段）；`joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)`，是摘要不是签名；L303 要求恢复时重算并与 COMMIT/Witness/SERVING_ADMITTED 逐字节比较。 | DEC-04 |

### 2.2 源码、测试与 fixture 核对结果

| 项 | 核对结果 | 等级 |
|---|---|---|
| Receipt TLV encoder / decoder | **不存在**。在 `src/**` 与 `tests/**` 中检索 `witness_unsigned_bytes`、`DOMAIN_WITNESS_RECEIPT`、`WitnessReceipt`、`len(u32be)` 均无实现命中。 | `SRC` |
| `struct.pack(">I", ...)` 命中位置 | 仅 `journal_ipc.py:80`（IPC 帧长）、`iam_ccj.py` 帧头长度域及 `tests/test_iam_ccj.py` 的帧头篡改测试；均属**帧层**，不是 Receipt 内层 TLV。 | `SRC` |
| WITNESS_ACK 测试帧 | `tests/test_iam_ccj.py`、`tests/test_iam_ccj_writer_signature.py` 含 `FRAME_TYPE_WITNESS_ACK` 帧，但使用**通用测试 payload**，不构成 Receipt 编码测试。 | `SRC` / `TEST`（仅帧层） |
| canonical byte fixture | 检索 `fixture` 目录仅得 `experiments/agent_iam_zkp_iam_integration/fixtures` 与 `experiments/p2_5_1_web_proof_adapter/tests/e2e_fixture_export.rs`；**未发现** WitnessReceipt canonical byte fixture 或 WITNESS_ACK payload fixture。 | `SRC` |
| `canonical_json_bytes()` | `src/online_budget/canonical.py:13–23`：`json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`；源码中用于 Trust Root/DAG 类对象，**未绑定**到 WITNESS_ACK payload。 | `SRC` |
| Base64 原语 | `canonical.py:43–50`：`base64.b64decode(value, validate=True)`；为标准 Base64 原语，未绑定到 WITNESS_ACK payload。 | `SRC` |
| CCJ Parser 职责 | `src/online_budget/iam_ccj.py` 只切帧并保留 raw payload 与摘要链，不解析 Receipt（帧头 `>4sHBHIQ32sI`）。 | `SRC` |

**结论**：当前冻结语料中没有任何已落地编码器、解码器或字节 fixture 可以固定 DEC-01 / DEC-02 的某一解释；不存在依赖某种读法的可查兼容性实现（部署面未审计，记为 `UNKNOWN`）。

---

## 3. 跨裁决项已确认事实（不属于 HOLD）

| # | 事实 | 证据 |
|---|---|---|
| F1 | WITNESS_ACK payload 的 **4 个逻辑字段**已确定：`external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`。它们不是 CCJ 帧头字段。 | E-01、`SRC` |
| F2 | WitnessReceipt **12 字段逻辑结构**已确定：11 unsigned + 1 签名；字段 12 `witness_signature` 不进入 unsigned bytes。 | E-05、E-10、`SRC` |
| F3 | 签名输入公式为 `DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes`；域常量 24 字节已确定。 | E-05、E-12、`SRC` |
| F4 | `external_witness_id` ↔ 内层字段 3、`witness_counter` ↔ 内层字段 8 的**逐字节镜像**已明确（`SRC`），且单调裁决只用内层已验签值。 | E-07、E-08、`SRC` |
| F5 | 内层字段 9 为 `commit_record_digest`(raw32)，字段 10 为 `joint_decision_digest`(raw32)；`joint_decision_digest` 是摘要而非签名。 | E-05、E-16、`SRC` |
| F6 | E3 Commit/Witness 是持久化状态对象（8 字段），与 WITNESS_ACK payload 逻辑字段、CCJ 帧头分属不同层。 | E-13、E-14、`SRC` |
| F7 | 外层 Writer 签名有效 ≠ 内层 Witness Receipt 有效；二者缺一不可。 | E-07、E-11、`SRC` |
| F8 | 四种长度候选的字节数来自 R2.1 §8 的**内联复算**（`ARCH`），未运行项目测试，不是实测值，也不是已冻结协议长度。 | R2.1 §8、`ARCH` |

---

## 4. 数据层次速查（供 DEC-04 使用）

| 层 | 内容 | 备注 |
|---|---|---|
| L0 | CCJ 物理帧：帧头 + **不透明 payload 原始字节** + `payload_digest` + `record_digest` + `frame_signature` | Parser 不解析 payload 内部字段（`SRC`） |
| L1 | WITNESS_ACK payload 逻辑字段（4 个，见 F1） | 物理序列化方式 `BLOCKED`（DEC-01） |
| L2 | WitnessReceipt 对象（12 字段） | TLV 字节布局 `BLOCKED`（DEC-02） |
| L3 | 验证后的 Witness evidence：内层验签 + 三标识绑定 + digest/activation 绑定 + 镜像校验 + 前缀内单调裁决全部通过 | 职责见 R2.1 §14；未实现 |
| L4 | E3 Commit/Witness 持久化状态对象（8 字段） | 字段来源 `BLOCKED`（DEC-04） |

> **编号提醒**：R3.2.9 §11.2 的 "L1/L2/L3" 是 **schema 计数层级**（E1–E4 为 L1、WitnessReceipt/JD 为 L2、密钥记录为 L3）；本表的 L0–L4 是**数据流转层次**。两套编号不可混同。

---

## 5. DEC-01 — WITNESS_ACK payload 的物理序列化

### 5.1 Decision ID
`DEC-01`（对应 R2.1 HOLD-1）。当前状态：`BLOCKED`。

### 5.2 问题描述
四个 payload 逻辑字段（F1）已确定，且三个摘要/签名**抽象公式**已有规范定义（见 §5.3 A 类）；尚未冻结的是这些公式所依赖的**物理编码与 canonical byte 构造**（§5.5 B 类）。因此不能把"公式已定义"误列为"公式待裁决"，也不能把"物理编码未定"误读为"公式不存在"。

### 5.3 已确认事实

**A. 已确定的抽象协议公式（`SRC`）**：
- `payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)`（R3.2.4 §5.3 L340、L374；`DOMAIN_PAYLOAD` = 16 字节 `IAM2-PAYLOAD-v1\0`）。
- WitnessReceipt 内层签名输入：`DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes`（R3.2.6 §6.2 L265；域常量 24 字节，E-12）。
- Writer 外层签名输入：`DOMAIN_SIGNATURE || frame_body_without_signature`（R3.2.6 §6.5 L307）。
- 上述三个公式的域分离常量与拼接顺序已有精确定义，**不属于维护者待裁决事项**。

**B. 有关但未由公式确定的事实**：
- 4 个必需逻辑字段及其禁止字段清单（F1，E-01）。
- `witness_receipt` 长度约束 ≤ 4096 字节与 `WITNESS_RECEIPT_TOO_LARGE` 失败码（E-02）；**计算口径未定**。
- 历史措辞同时出现"原文字节"与"（12 字段的）规范化对象"（E-04、E-07）。
- Writer 只能原样嵌入已签名 Receipt 字节（E-07、E-11）。
- CCJ Parser 只保留 raw payload；`payload_digest` 作用于原始 payload 字节（`SRC`）——但 `payload_bytes` 的唯一构造方式仍未定。

### 5.4 原始规范证据
已有公式：R3.2.4 §5.3 L340 / L374（`payload_digest`）、R3.2.6 §6.2 L265（内层签名输入）、R3.2.6 §6.5 L307（外层签名输入）。
未决物理编码：E-01（R3.2.4 §4.1.2 L154–161）、E-02（§4.3.2 L285–295）、E-04（R3.2.5 §6.3 L272）、E-07（R3.2.6 §6.5 L306–309）、E-11（R3.2.9 §6.5 L238–239）；源码证据见 §2.2（`canonical.py:13–23`、`:43–50`，`iam_ccj.py` 帧层职责）。

### 5.5 当前无法确定的内容
以下均为 **B 类（物理编码与字节构造）**未决项；§5.3 A 类的三个摘要/签名公式已由规范定义，**不在待裁决之列**：
1. 容器：UTF-8 JSON / 二进制 TLV / 其他。
2. 字段名、字段顺序、类型标签、长度前缀宽度。
3. `witness_receipt` 承载形式：裸 raw bytes + 长度前缀 / 嵌套对象 / Base64 字符串。
4. Base64 变体与 padding，以及解码后是否要求重新编码一致。
5. 4096 字节上限的计算口径（是否含长度前缀、外层封装、签名）。
6. 缺失 / 重复 / 额外字段、错误类型、非 UTF-8、非法 JSON 的失败行为。
7. canonicalization 边界：`canonical_json_bytes()` 是否作用于 WITNESS_ACK payload；它只覆盖外层还是也参与 Receipt 内层签名。
8. 四个逻辑字段如何编码成唯一的 `payload_bytes` 并使已确定的 `payload_digest` 公式成立；WitnessReceipt 字段编码如何唯一生成 `witness_unsigned_bytes` 并使已确定的内层签名公式成立；Receipt 编码与外层 payload 编码之间的边界如何明确。

### 5.6 候选解释
| 候选 | 容器 | Receipt 嵌入 | 状态 |
|---|---|---|---|
| P1 | UTF-8 JSON（对象） | 嵌套对象或 Base64 字符串 | 无唯一原文支持；不得默认采用 |
| P2 | 二进制 TLV 直拼 | 裸字节 + 长度前缀 | 无唯一原文支持；不得默认采用 |
| P3 | 其他规范维护者指定的容器 | 由维护者定义 | 未定义 |

> 项目存在 `canonical_json_bytes()` 与原语级 Base64 helper **不构成**选择 JSON/Base64 的依据（`SRC`）。四种长度候选（DEC-02）与本项的容器选择是**正交**决策。

### 5.7 维护者必须回答的问题
1. WITNESS_ACK 的物理 payload schema 是什么（四个字段的物理类型与编码）？
2. 四个逻辑字段分别使用什么物理类型与编码？
3. `witness_receipt` 是直接嵌入原始 canonical bytes，还是采用其他封装？
4. canonical bytes 的生成规则是否足以唯一确定 `payload_bytes`？
5. WitnessReceipt 的字段编码如何唯一生成 `witness_unsigned_bytes`？
6. 现有签名和摘要公式是否需要补充编码层面的规范说明？
7. 是否需要提供完整的 WITNESS_ACK payload 与 WitnessReceipt canonical byte fixtures？

### 5.8 推荐的规范修改位置
R3.2.4 §4.1.2 之后新增"WITNESS_ACK payload 物理编码"小节；并在 R3.2.6 §6.5 明确"原文字节"与"规范化对象"的统一含义。修订需由维护者确认后方可生效。

### 5.9 实现影响
决定 Payload Decoder 的全部字节行为、`payload_digest` 重算、Writer 帧签名覆盖内容、Receipt Decoder 的输入边界。未裁决前无法实现 payload 编解码或生成合法帧。

### 5.10 需要补充的测试或 fixture
至少一个完整合法 payload 的 canonical byte fixture、Receipt 裸字节 fixture、缺失/重复/额外字段与非 UTF-8/非法编码的负例向量；fixture 必须在裁决后生成，不得由实现方自行拟定。

### 5.11 当前状态
`BLOCKED`。抽象摘要与签名公式已有定义（§5.3 A 类），但其依赖的物理编码及 canonical byte 构造尚不能从现有规范唯一确定（§5.5 B 类）。本次文字修订不解决该协议问题。

---

## 6. DEC-02 — WitnessReceipt 长度前缀与 TLV 编码

### 6.1 Decision ID
`DEC-02`（对应 R2.1 HOLD-2）。当前状态：`BLOCKED`。

### 6.2 问题描述
字段表对 opaque UTF-8 字符串写"长度前缀 `uint16 BE`"，同节 canonical 规则对全部 unsigned 字段写 `length(uint32 BE, 4 字节)`。字符串字段**数量随版本变化**（R3.2.5 为 3 个，R3.2.6 起为 4 个，见 §6.3），但两组长度是否落在同一字节位置、抑或分属外层与内层，原文未能唯一确定。

### 6.3 已确认事实
- 12 字段逻辑结构与字段顺序 1→11；字段 12 排除在 unsigned bytes 之外（F2、F3）。该 12 字段结构自 R3.2.6 起确立；R3.2.5 为 10 字段版本。
- **字段表 `uint16 BE` 的字符串字段逐版本核对（`SRC`，见下表）**：R3.2.5 仅 3 个字符串字段；R3.2.6 新增字段 3 `external_witness_id` 后为 4 个，R3.2.7 / R3.2.8 原文逐项核对延续 4 个。R3.2.9 §6.2 压缩字段表后不再逐项标注 `uint16 BE`。

| 规范版本 | 字段数 | opaque UTF-8 字符串字段（`uint16 BE`） | 原文行号 |
|---|---|---|---|
| R3.2.5 | 10 | `witness_id`、`witness_key_id`、`activation_id`（3 个） | §6.2 L251–253 |
| R3.2.6 | 12 | 上述 3 个 + `external_witness_id`（字段 3，共 4 个） | §6.2 L248–251 |
| R3.2.7 | 12 | `witness_id`、`external_witness_id`、`witness_key_id`、`activation_id`（4 个，延续） | §6.2 L252–255 |
| R3.2.8 | 12 | `witness_id`、`external_witness_id`、`witness_key_id`、`activation_id`（4 个，延续） | §6.2 L258–261 |

- canonical 规则同时明确："其余字段 `length` 固定：`uint8=1`、`uint64=8`、digest=32"（E-05 L263）。
- 同构写法出现在撤销对象 / JD / Trust Root Update 等协议族（E-16 及 R3.2.9 §8.9），说明这是跨协议族的文本模式，而非单一孤立笔误。
- 当前源码/测试中**没有** Receipt TLV 编码器、字节 fixture 或部署接收方可作为兼容性证据（§2.2）。

### 6.4 原始规范证据
E-03（R3.2.5 §6.2 L250–266）、E-05（R3.2.6 §6.2 L245–265）、E-09（R3.2.7/8 §6.2）、E-10（R3.2.9 §6.2 L227–230）、E-12（§10.1 L639）。

### 6.5 当前无法确定的内容
- 字段表的 `uint16 BE` 指向 TLV 外层长度、字符串 value 内部长度，还是不应进入字节流的历史描述标签。
- canonical 规则的 `u32be` 是否唯一外层长度。
- 字符串 `value` 是裸 UTF-8 字节，还是 `uint16be(len) || UTF8`。
- 该裁决是否对撤销对象 / JointDecision / Trust Root Update 一体适用。
- 是否存在语料外的已部署接收方依赖某种读法（`UNKNOWN`，未做部署面审计）。

### 6.6 候选解释

| 解释 | 外层 TLV 长度 | 字符串内部长度 | unsigned bytes | signature input | 字节数（`ARCH`，R2.1 §8 内联复算） |
|---|---|---|---|---|---|
| A | `uint32 BE` | 无 | 按 `tag(u8)||u32be(len)||value` 拼接 | `DOMAIN`(24B) + unsigned | 164 B / 188 B |
| B | `uint32 BE` | `uint16 BE` | 字符串 value 前多 2B 内部前缀 | 同上，随 unsigned 增长 | 172 B / 196 B |
| C | `uint16 BE` | 无 | 外层长度域由 4B 变 2B | 同上，随 unsigned 缩短 | 142 B / 166 B |
| D | `uint16 BE` | `uint16 BE` | 外层 2B + 内部 2B | 同上 | 150 B / 174 B |

> 上表字节数仅为**候选解释的内联计算结果**（`ARCH`），不是实测结果、不是 `TEST-RUN`、不是已冻结协议长度。四种候选在字节层互斥；示例字段取值见 R2.1 §8.2。

### 6.7 维护者必须回答的问题
1. R3.2.6 §6.2 的 `opaque UTF-8，长度前缀 uint16 BE` 是 (a) TLV 外层长度、(b) 字符串 value 内部长度，还是 (c) 不进入字节流的历史描述标签？
2. canonical 规则 `length(uint32 BE, 4 字节)` 与字段表 `uint16 BE` 是否落在同一字节位置？
3. 字符串 `value` 的最终定义为哪一种？
4. 裁决是否对全协议族一体适用？若否，哪些对象除外？
5. 是否存在依赖某种读法的已部署接收方？
6. 最终规则的 canonical byte fixture 是什么？

### 6.8 推荐的规范修改位置
R3.2.6 §6.2 "canonical 编码规则（精确）"与字段表"编码"列；R3.2.9 §6.2、§7.3、§8.9.3 同步；必要时以新 addendum 统一废止旧解释。修订需由维护者确认。

### 6.9 实现影响
直接决定 `witness_unsigned_bytes` 的每一个字节与 `witness_signature` 的验签输入；影响 Receipt Decoder、签名验证器、所有协议族编码器的一致性。未裁决前无法实现任何可互操作的 Receipt 字节处理。

### 6.10 需要补充的测试或 fixture
至少一份完整、可复现的 canonical byte fixture（含 4 个字符串字段、3 个 uint64、2 个 raw32、2 个 uint8、字段 12 排除说明）；以及长度前缀宽度冲突的反例向量。

### 6.11 当前状态
`BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`。本阶段不选择任何候选作为冻结协议。R3.1 仅纠正字段版本的字符串数量描述，不构成长度编码规则的裁决；§6.6 四候选及其字节计算结果原样保留。

---

## 7. DEC-03 — `confirmed_record_digest` 的镜像关系

### 7.1 Decision ID
`DEC-03`（对应 R2.1 HOLD-3 的未决部分）。当前状态：`BLOCKED`。

### 7.2 问题描述
外层 payload 字段 `confirmed_record_digest` 与内层 Receipt 字段 9 `commit_record_digest` 是否必须逐字节相等，规范内部存在张力：泛化镜像规则可能覆盖它，但未点名；显式校验清单未列它。

### 7.3 已确认事实
- `confirmed_record_digest` 是 WITNESS_ACK payload 的 4 个逻辑字段之一（E-01、E-07）。
- 外层约束："必须命中某已验证 COMMIT 的 `record_digest`"；未命中 → `WITNESS_DANGLING_REFERENCE`，乱序 → `WITNESS_REFERENCE_OUT_OF_ORDER`（E-02）。
- 内层字段 9 约束："唯一命中某已验证 COMMIT 的 `record_digest`"（E-05 L255）。
- `external_witness_id` ↔ 字段 3、`witness_counter` ↔ 字段 8 的镜像已被明确校验（F4），**不含** `confirmed_record_digest`（E-08 L318）。

### 7.4 原始规范证据
E-01（R3.2.4 §4.1.2 L159）、E-02（§4.3.2 L293）、E-05（R3.2.6 §6.2 L255）、E-07（§6.5 L306/L309）、E-08（§6.6 L318）、E-11（R3.2.9 §6.5/§6.6 泛化表述）。

### 7.5 当前无法确定的内容
规范内部三句话必须并列呈现，不得简化为"没有任何等值要求"：
1. E-07 L306 明确把 `confirmed_record_digest` 列为外层 payload 字段；
2. E-07 L309 的泛化规则称"外层镜像字段必须与内层对应值逐字节相等"，**未点名**其内层对应字段是否为字段 9；
3. E-08 L318 的显式校验清单只列 `external_witness_id` 与 `witness_counter`，**未列** `confirmed_record_digest`。

另：两个字段"都引用某 COMMIT"只说明各自满足引用约束，**不能**推出二者逐字节相等或必须引用同一 COMMIT（`ARCH`）。

### 7.6 候选解释
| 候选 | 关系 | 影响 |
|---|---|---|
| M1 | 必须逐字节等于字段 9 | 需在 §6.6 增加显式校验步与失败码；写错 digest 即 fail closed |
| M2 | 仅要求"各自命中已验证 COMMIT"，无逐字节相等要求 | 需明确二者各自代表的对象与允许不一致时的语义 |
| M3 | 派生关系（例如外层为被确认 COMMIT 的摘要、内层为另一对象摘要） | 需明确派生公式与绑定顺序 |

### 7.7 维护者必须回答的问题
1. `confirmed_record_digest` 是否必须与 `commit_record_digest` 逐字节相等？
2. 若相等，规范应在哪个章节明确规定，并增加哪一步校验？
3. 若不相等，两个 digest 分别代表什么对象？
4. §6.5 的泛化镜像规则是否覆盖该字段？
5. §6.6 是否需要增加显式验证步骤？
6. 不匹配时返回什么错误或拒绝原因？

### 7.8 推荐的规范修改位置
R3.2.6 §6.5（明确泛化规则的适用字段集）与 §6.6 步骤 6（显式清单）；R3.2.4 §4.1.2 / §4.3.2 同步失败码。

### 7.9 实现影响
决定 Evidence Binder 的 digest 校验逻辑、COMMIT 绑定顺序与失败码；若选 M1，还需明确是两个字段都校验还是只校验内层。未裁决前无法实现安全的绑定验证。

### 7.10 需要补充的测试或 fixture
两个镜像字段的等值/不等值正反向向量；若选 M1，需"外层等于字段 9"与"外层指向另一合法 COMMIT"两类反例及期望失败码；若选 M2/M3，需各自定义对象的区分向量。

### 7.11 当前状态
`BLOCKED`。在不引入未经授权的协议解释的前提下，不预设相等，也不预设无等值要求。

---

## 8. DEC-04 — E3 持久化对象字段来源

### 8.1 Decision ID
`DEC-04`。当前状态：`BLOCKED`（依赖 DEC-01/DEC-02/DEC-03，且自身存在字段名差异）。

### 8.2 问题描述
R3.2.9 §11.2 定义 E3 Commit/Witness 为 8 字段持久化状态对象；这些字段分别来自 WITNESS_ACK payload、WitnessReceipt、COMMIT、JointDecision 或仅在持久化层存在，但原文未逐字段给出完整来源映射。R3.2.4 与 R3.2.9 对其中一个字段的名称亦不一致。

### 8.3 已确认事实
- E3 为 8 状态字段（E-13）；其字段集**不是** WITNESS_ACK payload 的 4 逻辑字段（F1、F6）。
- `witness_counter` 在 E3 中被标注为"镜像"（E-13 L672）；按 R3.2.6 §6.3，单调裁决只用内层已验签值。
- `durability_level` 是 COMMIT payload 的必需字段（E-15），不是 WITNESS_ACK payload 字段。
- JointDecision 是独立 L2 对象（16 字段），`joint_decision_digest` 是其摘要（E-16）。

### 8.4 原始规范证据
E-13（R3.2.9 §11.2 L672）、E-14（R3.2.4 §12.2 L787–794、§12.3 L811）、E-15（R3.2.4 §4.1.1 L131–145、§4.3.1 L283）、E-16（R3.2.9 §7.2/§7.3）、E-06/E-07/E-08（镜像与绑定）。

### 8.5 当前无法确定的内容

**`external_witness_id` 身份映射的版本表达（`SRC` 原文区分）**：
- **A. 历史版本表达**：R3.2.4 §4.3.2 L289 写 `external_witness_id == trust_root.witness_identity`，否则 `UNKNOWN_WITNESS`。
- **B. 后续映射模型**：R3.2.6 §6.4 定义 `external_witness_map`（`external_witness_id → witness_id`，**单射**）；R3.2.7 §6.2 L252–253 明确字段 2 `witness_id` "须命中 Trust Root `witness_identity` 表的键（§11.1）"、字段 3 经单射映射命中字段 2；R3.2.9 §11.1 L662 规定 `external_witness_map` 单射且值命中 `witness_identity`。即 `external_witness_id` 是外部标识、`witness_id` 是内部逻辑身份，二者经单射 map 关联。该模型已较完整，**不得描述为"映射关系完全未知"**。
- **C. 仍待裁决**：历史相等表达与后续映射模型之间的替代关系、规范效力与兼容性尚未正式裁决。本阶段既不把 R3.2.4 旧式表达认定为当前有效规则，也不擅自宣告其已废止；不把后续模型描述为不存在，也不在缺少正式裁决证据时将其标为 `RESOLVED`。

其余未决项：
- R3.2.4 §12.3 L811 把 E3 第 8 字段写为 `joint_decision_digest`，R3.2.9 §11.2 L672 写为 `joint_decision`（对象）；两处都计 8 字段。应持久化摘要、对象本身还是对象引用，未裁决。
- 每个 E3 字段的权威来源层与转换规则未逐字段冻结。

### 8.6 逐字段来源矩阵

| E3 字段（按 R3.2.9 §11.2） | 可能来源 | 当前证据 | 是否明确 | 待维护者裁决 |
|---|---|---|---|---|
| `commit_record_digest` | 内层 Receipt 字段 9 / 已验证 COMMIT 帧计算 | E-05 L255；E-14 L787 标"不可变派生（帧计算）" | 部分明确 | 持久化值取 Receipt 字段 9 还是 COMMIT 重算值；两者不等时如何处理 |
| `commit_state` | 仅 E3 持久化状态 | E-13 L672；无 WITNESS_ACK payload 来源 | **否** | 来源字段与生成规则（`UNKNOWN`/`TODO`） |
| `external_witness_id` | payload 逻辑字段 / 内层字段 3 / 信任根单射映射 | E-01、E-06、E-08 L318；R3.2.6 §6.4、R3.2.7 §6.2 L252–253、R3.2.9 §11.1 L662（§8.5 B） | 基本明确（两处逐字节相等；后续映射模型已定义） | 持久化时以 payload 解码值为准还是以信任根映射解析值为准；R3.2.4 §4.3.2 L289 的旧式相等表达与后续单射映射模型的替代关系/规范效力（§8.5 C） |
| `witness_counter`（镜像） | 内层字段 8（已验签）/ payload 外层镜像 | E-05 L254、E-07 L309、E-08 L318；R3.2.6 §6.3"单调只用内层值" | 部分明确 | E3 标注"镜像"是否指外层值；持久化应取内层已验签值还是外层值 |
| `witness_receipt` | payload 承载的 Receipt 原文字节 | E-07 L306/L309；承载形式见 DEC-01 | 否（依赖 DEC-01） | 持久化原始字节还是解码对象；与 Receipt 内层签名的关系 |
| `confirmed_record_digest` | payload 逻辑字段；可能与字段 9 相等 | E-01、E-07、E-08；见 DEC-03 | **否** | 等值关系与对应内层字段（DEC-03 裁决后回填） |
| `joint_decision` / `joint_decision_digest` | JointDecision 对象 / 其 SHA-256 摘要 / 已验证 COMMIT | E-13 L672 写 `joint_decision`；E-14 L793/L811 写 `joint_decision_digest`；E-16 | **否** | 字段名与持久化对象类型（摘要、完整对象或引用）必须二选一 |
| `durability_level` | 已验证 COMMIT payload 字段 | E-15（`SRC`）；E-14 L794 标"是（payload）" | 基本明确 | 是否允许 WITNESS_ACK 影响该值；R3.2.4 §4.3.2 L294 明确 WITNESS_ACK 不推进配置/不构成 Commit Point |

### 8.7 维护者必须回答的问题
1. 上表每个 E3 字段的权威来源层是哪一个？
2. `joint_decision` 与 `joint_decision_digest` 哪个是 E3 的正式字段名？持久化的是摘要、对象还是引用？
3. E3 中标注"镜像"的 `witness_counter` 取内层已验签值还是外层 payload 值？
4. `commit_record_digest` 取 Receipt 字段 9 还是 COMMIT 重算值？
5. `commit_state` 的来源规则是什么？
6. R3.2.4 §4.3.2 的 `external_witness_id == trust_root.witness_identity` 是否属于旧版本模型？后续单射映射模型是否正式取代它？R3.2.4 是否需要正式修订、废止或增加历史兼容说明？
7. 后续规范是否已足以确定运行时身份解析流程？是否还存在需要补充的映射唯一性或异常处理规则？
8. 上述映射写入哪个规范章节？是否需要与 schema 计数表同步修订？

### 8.8 推荐的规范修改位置
R3.2.9 §11.2 增加"E3 字段来源"列；R3.2.4 §12.2/§12.3 同步字段名；必要时新增 E3 schema addendum。修订需由维护者确认。

### 8.9 实现影响
决定 E3 状态写入、恢复重建与存储结构映射。不得把未知来源字段硬编码为某个协议字段；本项不设计数据库迁移，不修改 E3 实现。

### 8.10 需要补充的测试或 fixture
每个 E3 字段至少一条来源可追溯的恢复向量；字段名差异二选一后的 schema fixture；`joint_decision` 对象与 `joint_decision_digest` 摘要的对应关系向量。

### 8.11 当前状态
`BLOCKED`。依赖 DEC-01/DEC-02/DEC-03 的裁决结果，且自身字段名差异须由维护者裁决。`external_witness_id` 项理由已从"映射关系完全未知"调整为"后续映射模型已有定义（§8.5 B），但历史表达的规范效力与版本替代关系尚未正式裁决（§8.5 C）"。

---

## 9. 决策依赖关系

| 裁决项 | 前置依赖 | 被阻塞的下游 |
|---|---|---|
| DEC-01 | 无 | Payload Decoder、Writer 帧生成、DEC-04 的 `witness_receipt` 来源、MVP-02-05-01 |
| DEC-02 | 无（与 DEC-01 正交） | Receipt Decoder / 签名验证器、fixture、MVP-02-05-01 |
| DEC-03 | DEC-01（需要能定位外层 payload 字段） | Evidence Binder、DEC-04 的 `confirmed_record_digest` 来源、MVP-02-05-01 |
| DEC-04 | DEC-01 + DEC-02 + DEC-03 | E3 持久化映射、恢复重建、MVP-02-05-01 |

文本依赖图：

```
DEC-01 (payload 物理编码) ─┬───────────────────────┐
DEC-02 (TLV 长度/签名输入) ─┼───────────────────┐   │
                            │                   │   │
                            └──> DEC-03 (digest 镜像)
                                       │           │
                                       └──> DEC-04 (E3 来源映射)
                                                  │
                          DEC-01 + DEC-02 + DEC-03 + DEC-04
                                       │
                                       v
                            MVP-02-05-01 启动门槛
```

**注意**：本文整理完成 ≠ 协议问题解决。所有四项仍需维护者正式裁决。

---

## 10. MVP-02-05-01 启动门槛

在下列条件全部满足前，不得进入 MVP-02-05-01 的实现工作：

1. WITNESS_ACK 物理 payload schema 已由维护者裁决（DEC-01 `RESOLVED`）。
2. WitnessReceipt TLV 长度前缀与编码规则已由维护者裁决（DEC-02 `RESOLVED`）。
3. `confirmed_record_digest` 镜像关系已由维护者裁决（DEC-03 `RESOLVED`）。
4. E3 字段来源及映射规则已明确，字段名差异已消除（DEC-04 `RESOLVED`）。
5. 关键编码与验证规则已有**可复现 fixture**（由裁决结果派生，非实现方自拟）。
6. 对应规范文本已由维护者确认并落为正式修订。

**允许但不包装为启动**：不依赖上述未决项的独立准备工作（例如工具链整理、已有帧层代码的自检）可以进行，但不得称为 MVP-02-05-01 已启动，也不得借机固化任一候选解释。只要存在影响编码、签名、验证或持久化语义的未决项，相关实现即不得开始。

---

## 11. 状态汇总与未完成项

| Decision ID | 状态 | 阻塞原因 |
|---|---|---|
| DEC-01 | `BLOCKED` | payload 物理序列化无唯一历史依据（§5.5 八项） |
| DEC-02 | `BLOCKED` | `uint16 BE` / `uint32 BE` 层次关系原文未唯一确定（§6.5） |
| DEC-03 | `BLOCKED` | §6.5 泛化镜像与 §6.6 显式清单的张力未裁决（§7.5） |
| DEC-04 | `BLOCKED` | E3 字段来源不完整，且 `joint_decision` / `joint_decision_digest` 名称差异未裁决（§8.5） |

未完成项：四项裁决问题全部待维护者回答；裁决后需生成规范修订与 fixture。本阶段**没有** `RESOLVED` 项。

---

## 12. Workbuddy 实际执行的检查与测试（Workbuddy 报告）

> 本节为 **Workbuddy 报告**，描述本阶段实际执行的动作；不是 `TEST-RUN` 结果，不构成协议裁决证据。

### 12.1 Git 门禁（只读）
- `cat-file -t b66595c9…` → `commit`；其 parent = `340e91d2…`（R2），符合固定基线。
- 目标分支本地 `branch --list` 与 `ls-remote --heads` 均为空；目标 worktree 路径创建前为 `ABSENT`。
- parent 中历史 R2.1 目标文件存在，blob `08ee0491cbf534633538be4b3450b833ac599627`。
- 发布仓 `status --porcelain` 为空；其他 11 个 worktree 只读检查均 clean；未清理、覆盖或修改任何 worktree。
- `AUTO_MERGE.lock` 仅做存在性只读检查，未触碰。

### 12.2 规范原文核对
按 §2.1 的 E-01～E-16 逐条读取 R3.2.4 / R3.2.5 / R3.2.6 / R3.2.7 / R3.2.8 / R3.2.9 与 R2.1 文件，记录章节与行号；未只依赖 R2.1 摘要。核对中发现 E-14（`joint_decision` vs `joint_decision_digest`）这一新增原文差异，已纳入 DEC-04。

### 12.3 源码 / 测试 / fixture 核对
按 §2.2 执行检索；结论：无 Receipt TLV 编码器/解码器、无 canonical byte fixture、无 WITNESS_ACK payload fixture；WITNESS_ACK 测试帧使用通用 payload。

### 12.4 测试运行
**未运行项目测试**。字节数 164/188、172/196、142/166、150/174 沿用 R2.1 §8 的内联复算结果，标记为 `ARCH`；本阶段未新增字节计算，未声称 `TEST-RUN`。

### 12.5 文档自检
`git diff --check`、文件范围检查、尾随空白检查在提交前执行，结果见最终交付报告。

---

## 13. 范围与边界声明

- 本文件是裁决输入，不是协议规范；未修改 R1/R2/R2.1、R3.2.x、Rust/Python 实现、测试或 E3 数据结构。
- 不声称本阶段实现了 Witness Receipt 验证，不声称外层 Writer 验签等价于内层 Witness 验签。
- 不声称前缀内计数单调性等价于整机防回滚（R3.2.9 §6.8 明确保留该边界）。
- 不声称存在已部署接收方依赖某种长度读法（部署面未审计，`UNKNOWN`）。
- 所有候选解释均未被本文件采纳为冻结协议。

---

## 14. FINAL STATUS

`BLOCKED`（研究状态）——四项协议裁决全部待维护者决定；文档交付状态为 `READY_FOR_INDEPENDENT_REVIEW`。

**未进入 MVP-02-05-01。**
