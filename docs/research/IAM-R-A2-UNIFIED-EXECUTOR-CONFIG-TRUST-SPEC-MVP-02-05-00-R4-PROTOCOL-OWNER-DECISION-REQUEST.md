# IAM-R-A2 Unified Executor Config Trust — MVP-02-05-00-R4

# Protocol Owner Decision Request

> **文档性质：正式裁决请求，供协议维护者逐项审阅与回复。不是协议规范，不作任何裁决，不启动实现。**
>
> 本文件把 R3.1《Protocol Owner Decision Register》（`331aaeceb6e13614ccd9f9fbfac504ad3ff46ed8`，已独立审查通过）登记的四项 `BLOCKED` 决策，转换为可直接回答的正式请求。R3.1 保留为历史证据登记，本文件**不修改** R3.1、R3.2.x 原始规范、任何源码、测试或 fixture。
>
> 所有字节长度均为 R2.1 §8 的**内联复算（`ARCH`）**，不是实测值、不是冻结协议长度；本文件**未生成**任何假定协议格式的 canonical byte fixture。

---

## 0. 执行摘要

| 项 | 内容 |
|---|---|
| 请求范围 | 4 项协议决策：DEC-01（WITNESS_ACK payload 物理序列化）、DEC-02（WitnessReceipt TLV 长度与编码）、DEC-03（`confirmed_record_digest` 镜像关系）、DEC-04（E3 字段来源及身份映射） |
| 当前状态 | **四项全部 `BLOCKED`**；本请求不把任何一项改为 `RESOLVED` |
| 前置工作 | R3.1 已完成证据整理并建立 E-01～E-16 证据登记；**证据整理完成 ≠ 协议问题已解决** |
| 本请求立场 | **不预设任何候选方案为最终答案**；候选仅用于帮助维护者比较影响 |
| 维护者任务 | 对每项 DEC 逐条回答 §4–§7 中的编号问题，填写 §8 回复模板，给出正式裁决或 `NEEDS_FURTHER_EVIDENCE` |
| 裁决后顺序 | 见 §9：更新登记 → 修订规范 → 生成 fixture → 建立测试 → 重新评估 MVP-02-05-01 启动门槛 |

---

## 1. 固定基线与范围

| 项 | 值 |
|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 固定 parent SHA | `331aaeceb6e13614ccd9f9fbfac504ad3ff46ed8`（R3.1） |
| R3.1 tree SHA | `05c1c8dfabe62e64abebb898f39463e2029b952d` |
| R3.1 parent | `4dd2557d54ce2c031ef83b18129d7b658ac7c021`（R3） |
| 目标分支 | `iam-mvp-02-05-00-r4-protocol-owner-decision-request` |
| 目标 worktree | `D:\Research\online-agent-budget-lab-iam-mvp-02-05-00-r4` |
| 唯一新增文件 | `docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-MVP-02-05-00-R4-PROTOCOL-OWNER-DECISION-REQUEST.md` |

**证据等级**（沿用 R3.1 §0.2）：`SRC` 历史规范或源码直接定义；`ARCH` 由明确规则推导的架构/字节计算；`TEST` 现有测试源码覆盖；`TEST-RUN` 实际运行测试记录；`UNKNOWN` 冻结语料无法确定；`TODO` 需维护者裁决。

---

## 2. 决策总览

| Decision ID | 当前状态 | 主要问题（一句话） | 所需裁决 | 下游影响 | 依赖 |
|---|---|---|---|---|---|
| DEC-01 | `BLOCKED` | 四个逻辑字段如何组成唯一 `payload_bytes`、Receipt 如何嵌入 | 物理 payload schema、字段类型/顺序/编码、Receipt 嵌入、canonical bytes 构造 | Payload Decoder、Writer 帧生成、DEC-04 的 `witness_receipt` 来源、MVP-02-05-01 | 无 |
| DEC-02 | `BLOCKED` | 字段表 `uint16 BE` 与 canonical 公式 `uint32 BE` 的层次关系 | 长度前缀宽度/字节序/计算范围、嵌套长度、版本兼容 | Receipt Decoder / 签名验证器、fixture、MVP-02-05-01 | 无（与 DEC-01 正交） |
| DEC-03 | `BLOCKED` | 外层 `confirmed_record_digest` 是否须等于内层字段 9 | 等值关系、约束章节、失败码、异 COMMIT 处理 | Evidence Binder、DEC-04 的 `confirmed_record_digest` 来源、MVP-02-05-01 | DEC-01（需能定位外层 payload 字段） |
| DEC-04 | `BLOCKED` | E3 八字段各自来源、`joint_decision` 名称二选一、身份映射历史规则效力 | 逐字段权威来源层、字段名与对象类型、`durability_level` 约束、旧表达兼容关系 | E3 持久化映射、恢复重建、MVP-02-05-01 | DEC-01 + DEC-02 + DEC-03 |

依赖关系图（**原样保留 R3.1 §9，不得改动**）：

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

---

## 3. 跨裁决项已确认事实（不需维护者裁决，供回答时参考）

| # | 事实 | 证据 |
|---|---|---|
| F1 | WITNESS_ACK payload 的 4 个逻辑字段已确定：`external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`；它们不是 CCJ 帧头字段 | R3.2.4 §4.1.2 L152–161，`SRC` |
| F2 | WitnessReceipt 12 字段逻辑结构已确定（11 unsigned + 1 签名）；字段 12 `witness_signature` 不进入 unsigned bytes | R3.2.6 §6.2 L243–267；R3.2.9 §6.2 L227–230，`SRC` |
| F3 | 内层签名输入公式为 `DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes`；域常量 24 字节已确定 | R3.2.6 §6.2 L265；R3.2.9 §10.1 L634，`SRC` |
| F4 | `external_witness_id` ↔ 内层字段 3、`witness_counter` ↔ 内层字段 8 的逐字节镜像已明确，且单调裁决只用内层已验签值（外层 counter 为派生镜像） | R3.2.6 §6.2 L269、§6.5 L309、§6.6 L318，`SRC` |
| F5 | 内层字段 9 为 `commit_record_digest`(raw32)，字段 10 为 `joint_decision_digest`(raw32)；后者是摘要而非签名 | R3.2.6 §6.2；R3.2.9 §7.2 L283，`SRC` |
| F6 | E3 Commit/Witness 是持久化状态对象（8 字段），与 WITNESS_ACK payload 逻辑字段、CCJ 帧头分属不同层 | R3.2.9 §11.2 L672；R3.2.4 §12.2/§12.3，`SRC` |
| F7 | 外层 Writer 签名有效 ≠ 内层 Witness Receipt 有效；二者缺一不可 | R3.2.6 §6.5 L307–309；R3.2.9 §6.5 L239，`SRC` |
| F8 | 四种长度候选的字节数来自 R2.1 §8 内联复算（`ARCH`），未运行项目测试，不是实测值或冻结协议长度 | R2.1 §8，`ARCH` |
| F9 | 当前冻结语料中无 Receipt TLV 编码器/解码器、无 canonical byte fixture、无 WITNESS_ACK payload fixture；WITNESS_ACK 测试帧使用通用测试 payload | R3.1 §2.2，`SRC` |

---

## 4. DEC-01 — WITNESS_ACK 物理 payload schema

### 4.1 Decision ID
`DEC-01` — 状态 `BLOCKED`

### 4.2 问题描述
四个 payload 逻辑字段（F1）与三个域分离的摘要/签名**抽象公式**（下文 4.3）均已确定；但四个字段如何编码成唯一的 `payload_bytes`、Receipt 如何嵌入、canonical bytes 如何构造仍未冻结，工程师无法据此写出唯一编码器/解码器。

### 4.3 已有规范证据（`SRC`，不需维护者重新决定）

| 项 | 公式 | 原文位置 |
|---|---|---|
| payload digest | `payload_digest = SHA256(DOMAIN_PAYLOAD || payload_bytes)`；`DOMAIN_PAYLOAD` = `IAM2-PAYLOAD-v1\0`（16 字节，hex `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00`） | R3.2.4 §5.3 L340、L374 |
| WitnessReceipt 内层签名 | `witness_signature = Ed25519(witness_sk, DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes)`；`DOMAIN_WITNESS_RECEIPT` = `IAM2-WITNESS-RECEIPT-v1\0`（24 字节，hex `49 41 4D 32 2D 57 49 54 4E 45 53 53 2D 52 45 43 45 49 50 54 2D 76 31 00`） | R3.2.6 §6.2 L265；R3.2.9 §10.1 L634 |
| Writer 外层签名 | `frame_signature = Ed25519(writer_sk, DOMAIN_SIGNATURE || frame_body_without_signature)`；`DOMAIN_SIGNATURE` = `IAM2-SIG-v1\0`（12 字节，hex `49 41 4D 32 2D 53 49 47 2D 76 31 00`） | R3.2.6 §6.5 L307；R3.2.9 §10.1 L633 |
| payload 逻辑字段 | 4 个必需字段 + 禁止配置字段 + 未知字段 `UNKNOWN_FIELD` | R3.2.4 §4.1.2 L152–161 |
| Writer 嵌入约束 | 物理帧由 Writer 编码，payload 含 Receipt **原文字节** + 3 个外层镜像；Writer 只能**原样嵌入**已签名 Receipt 字节 | R3.2.6 §6.5 L306、L309；R3.2.9 §6.5 L239 |
| 长度约束与失败码 | `witness_receipt` ≤ 4096 字节，否则 `WITNESS_RECEIPT_TOO_LARGE`；缺失 → `MISSING_WITNESS_FIELD` | R3.2.4 §4.3.2 L285–295（E-02） |

> **边界说明**：上述**抽象公式**已有定义，不属于待裁决事项；待裁决的是这些公式所依赖的**物理编码与 canonical byte 构造**（下节）。

### 4.4 尚未唯一确定的内容

1. 容器：UTF-8 JSON / 二进制 TLV / 其他。
2. 字段名、字段顺序、类型标签、长度前缀宽度（外层 payload 层）。
3. `witness_receipt` 承载形式：裸 raw bytes + 长度前缀 / 嵌套对象 / Base64 字符串。
4. Base64 变体与 padding，以及解码后是否要求重新编码一致。
5. 4096 字节上限的计算口径（是否含长度前缀、外层封装、签名）。
6. 缺失 / 重复 / 额外字段、错误类型、非 UTF-8、非法 JSON 的失败行为。
7. canonicalization 边界：`canonical_json_bytes()` 是否作用于 WITNESS_ACK payload；若作用，它只覆盖外层还是也参与 Receipt 内层签名。（源码中该 helper 与 `b64decode` 均未绑定到 payload，见 F9。）
8. `witness_unsigned_bytes` 如何由字段值**唯一**生成并满足既有内层签名公式（与 DEC-02 关联）。
9. 编码后的 payload 如何满足既有 `payload_digest` 公式；Receipt 编码与外层 payload 编码的边界如何明确。

### 4.5 候选解释（仅列示，不选择）

| 候选 | 容器 | Receipt 嵌入 | 说明 |
|---|---|---|---|
| A | UTF-8 JSON（canonical） | Base64 字符串 | 需冻结 Base64 变体、padding、字段顺序与重复键规则 |
| B | UTF-8 JSON（canonical） | 嵌套对象 | 需定义内层字段的 JSON 表示；与内层 TLV 签名的边界须明确 |
| C | 二进制 TLV | 裸 raw bytes + 长度前缀 | 需定义外层 tag/length 与 Receipt 字节的边界 |
| D | 其他（维护者指定） | 其他 | 需给出完整可复算规范 |

> 以上候选均**未被本文件采纳**。不得因项目中存在 `canonical_json_bytes()` 就推断必须采用 JSON。

### 4.6 维护者必须回答的问题

- **DEC-01-Q1**：WITNESS_ACK 的最终物理 payload schema 是什么（逐字段物理类型、顺序、长度、编码）？
- **DEC-01-Q2**：`witness_receipt` 是直接嵌入原始 canonical bytes，还是采用其他封装？若是 Base64，采用哪一变体、是否允许 padding、是否要求解码后重编码一致？
- **DEC-01-Q3**：canonical bytes 的生成规则由哪条规范唯一确定？`canonical_json_bytes()` 是否适用、适用范围是什么？
- **DEC-01-Q4**：WitnessReceipt 的字段编码如何唯一生成 `witness_unsigned_bytes`（与 DEC-02 联动）？
- **DEC-01-Q5**：4096 字节上限按什么口径计算？
- **DEC-01-Q6**：缺失 / 重复 / 额外字段、类型错误、非 UTF-8、非法 Base64/JSON 分别返回什么失败码？
- **DEC-01-Q7**：现有三个摘要/签名公式（§4.3）是否需要在编码层面补充规范说明？若是，补充在哪一章节？
- **DEC-01-Q8**：是否需要提供完整的 WITNESS_ACK payload 与 WitnessReceipt canonical byte fixtures？由谁生成与确认？

### 4.7 推荐的规范修改位置
R3.2.4 §4.1.2 / §4.3.2 增加"物理 payload schema"小节；R3.2.6 §6.5 明确 Receipt 嵌入与 canonical 构造；必要时新增独立的 WIRE-ENCODING 附录（由维护者决定形式）。

### 4.8 实现影响 / 测试要求
决定 Payload Decoder、Writer 帧生成、外层 payload digest 的输入字节，以及 DEC-04 的 `witness_receipt` 来源。要求：一个完整合法 payload fixture、一个逐字段 canonical byte fixture、覆盖 Q6 全部失败路径的测试向量。

### 4.9 当前状态
`BLOCKED`。抽象摘要/签名公式已定义，但其依赖的物理编码与 canonical byte 构造不能从现有规范唯一确定。**本请求未解决该问题。**

---

## 5. DEC-02 — WitnessReceipt TLV 长度与编码

### 5.1 Decision ID
`DEC-02` — 状态 `BLOCKED`

### 5.2 问题描述
字段表对部分 opaque UTF-8 字符串写"长度前缀 `uint16 BE`"，同节 canonical 规则对 unsigned 字段写 `length(uint32 BE, 4 字节)` 与 `len(u32be)`。原文未能唯一确定这两组长度是否落在同一字节位置、抑或分属外层与内层。

### 5.3 版本化字段数量（原文逐版核对，`SRC`）

| 规范版本 | 字段总数 | unsigned 字段数 | opaque UTF-8 字符串字段（字段表标注 `uint16 BE`） | 原文位置 |
|---|---|---|---|---|
| R3.2.5 | 10 | 9 | `witness_id`、`witness_key_id`、`activation_id`（**三个**） | §6.2 L251–253；canonical L263 为 `tag(uint8,1..9)` |
| R3.2.6 | 12 | 11 | 上述三个 + `external_witness_id`（**四个**），即紧接的 L248–251 | §6.2 L248–251；canonical L262 为 `tag(uint8,1..11)`，L265 `witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)` |
| R3.2.7 | 12 | 11 | 四个：`witness_id`、`external_witness_id`、`witness_key_id`、`activation_id` | §6.2 L252–255；canonical L266 / L269 同构 |
| R3.2.8 | 12 | 11 | 四个：同上 | §6.2 L258–261；canonical L272 / L275 同构 |
| R3.2.9 | 12 | 11 | 压缩字段表，**不再逐项标注** `uint16 BE` | §6.2 L227–230；L230 仍为 `len(u32be)` |

> 结论：R3.2.5 为 10 字段版本（3 字符串），自 R3.2.6 起为 12 字段版本（4 字符串，新增 `external_witness_id`）。该版本演进与 unsigned 字段数 9→11 同步。

### 5.4 四种候选长度编码解释（仅列示，不选择）

| 解释 | 外层 TLV 长度 | 字符串内部长度 | unsigned 长度（`ARCH`） | signature input 长度（`ARCH`） |
|---|---|---|---|---|
| A | uint32 BE | 无 | 164 B | 188 B |
| B | uint32 BE | uint16 BE | 172 B | 196 B |
| C | uint16 BE | 无 | 142 B | 166 B |
| D | uint16 BE | uint16 BE | 150 B | 174 B |

> 以上字节数为 R2.1 §8 内联复算（`ARCH`），**不是实测值或冻结协议长度**。DOMAIN 长度 24 B 已由 R3.2.9 §10.1 L634 确定（`SRC`）。

### 5.5 各候选对字节布局、签名输入与 Decoder 的影响

| 解释 | 字节布局影响 | 签名输入影响 | Decoder 影响 |
|---|---|---|---|
| A | 每个 TLV 前缀 4 字节；字符串 value 不含内部前缀 | `witness_unsigned_bytes` = 各 `tag||u32len||value` 串联；签名输入 = DOMAIN(24) + 164 B | 按 u32 读长度，字符串直接取 UTF-8 字节 |
| B | 同 A，但字符串 value 前多 2 字节 u16 内部长度 | unsigned 增加 4×2=8 B（四个字符串） | 需先按 u32 读 value，再从 value 内解析 u16 长度 |
| C | 每个 TLV 前缀 2 字节；签名公式中的 `len(u32be)` 需解释为文档笔误或另一层 | unsigned 减少 11×2=22 B | 按 u16 读长度；须解释 `len(u32be)` 公式的效力 |
| D | 前缀 2 字节 + 字符串内部 2 字节 | unsigned = 142 + 8 = 150 B | 双层长度解析；须同时解释公式与字段表 |

### 5.6 维护者必须回答的问题

- **DEC-02-Q1**：TLV 外层长度前缀采用什么编码规则（宽度、字节序）？
- **DEC-02-Q2**：字段表的 `uint16 BE` 与 canonical 公式的 `uint32 BE` 是否属于不同层次？若是，各自作用于哪一层、哪一类字段？
- **DEC-02-Q3**：若二者冲突，哪一表述为最终权威？另一表述应废止还是保留为历史兼容说明？
- **DEC-02-Q4**：长度计算范围如何界定——长度值是 value 字节数，还是含 tag/前缀自身？
- **DEC-02-Q5**：嵌套结构（若采用字符串内部长度）如何计算？字符串长度与整体 Receipt 长度的关系是什么？
- **DEC-02-Q6**：字符串长度单位是 UTF-8 字节数还是字符数？是否要求严格解码并重编码一致、是否拒绝 NUL / 空串？
- **DEC-02-Q7**：uint64 字段是否拒绝 bool / 负数 / 越界？digest 是否严格 32 字节？`witness_decision` enum 的合法取值集合是什么？
- **DEC-02-Q8**：缺失 / 重复 / 乱序 / 未知 tag / 尾随字节如何处理？
- **DEC-02-Q9**：字段 12 `witness_signature` 是否完全排除在 unsigned bytes 之外（F2 已确认，请正式确认）？
- **DEC-02-Q10**：R3.2.5（10 字段/3 字符串）与 R3.2.6+（12 字段/4 字符串）之间的版本兼容关系如何规定？是否需要历史兼容路径？
- **DEC-02-Q11**：请提供至少一个完整、可复现的 canonical byte fixture（逐字段、逐字节），并明确由谁生成与确认。

### 5.7 推荐的规范修改位置
R3.2.6 §6.2 canonical 规则、R3.2.9 §6.2 与 §10.1；并统一修订 R3.2.5–R3.2.8 字段表"编码"列。修订需由维护者确认。

### 5.8 实现影响 / 测试要求
决定 Receipt Decoder、签名验证器的输入字节与 `witness_unsigned_bytes` 构造。要求：四候选各一份逐字段字节表（仅作比较，不落地）、最终候选的 canonical byte fixture、长度边界与异常（重复/乱序/未知 tag/尾随字节）测试向量。

### 5.9 当前状态
`BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`。本阶段不选择任何候选作为冻结协议；本次仅按版本核对字段数量，不构成长度编码规则的裁决。

---

## 6. DEC-03 — `confirmed_record_digest` 的镜像关系

### 6.1 Decision ID
`DEC-03` — 状态 `BLOCKED`

### 6.2 问题描述
规范内部对 `confirmed_record_digest` 是否存在逐字节等值要求存在张力：外层 payload 定义了该字段，泛化镜像规则可能覆盖它，但显式校验清单未列它。须由维护者裁决。

### 6.3 三类规范内部证据（并存，需维护者统一）

| # | 证据 | 原文位置 | 含义 |
|---|---|---|---|
| 1 | WITNESS_ACK payload 的 4 个必需逻辑字段包含 `confirmed_record_digest`，约束为"命中某已验证 COMMIT 的 `record_digest`" | R3.2.4 §4.1.2 L159、§4.3.2 L289–295 | 外层字段存在，且为引用约束 |
| 2 | 泛化镜像规则："外层镜像字段必须与内层对应值逐字节相等，否则 fail closed"；§6.5 同时把 `confirmed_record_digest` 列为外层镜像之一 | R3.2.6 §6.5 L306、L309；R3.2.9 §6.5 L239 | **可能覆盖**该字段，但未点名其对应内层字段 9 |
| 3 | 显式验签清单的步骤 6 只列 `external_witness_id`、`witness_counter` 等于内层字段 3、8，**未列** `confirmed_record_digest` | R3.2.6 §6.6 L318；R3.2.9 §6.6 L242（通用 8 步，未逐字段点名） | 显式清单与泛化规则不一致 |

内层字段 9 `commit_record_digest` 的约束为"唯一命中某已验证 COMMIT 的 `record_digest`"（R3.2.6 §6.2 L255 区域）。

### 6.4 不得推导的边界
"两个字段各自命中合法 COMMIT"**只说明各自满足引用约束**，既**不**推出二者必须逐字节相等，也**不**推出二者必须不需要相等。本文件不预设任一方向。

### 6.5 维护者必须回答的问题

- **DEC-03-Q1**：外层 `confirmed_record_digest` 是否必须与内层 `commit_record_digest`（字段 9）逐字节相等？
- **DEC-03-Q2**：若必须相等，应在哪一章节增加明确约束？是否需要同时修改 §6.6 显式清单（步骤 6）？
- **DEC-03-Q3**：若不相等，两个字段分别代表什么对象/语义？
- **DEC-03-Q4**：§6.5 的泛化镜像规则是否覆盖 `confirmed_record_digest`？若覆盖，为何 §6.6 L318 未列？若不覆盖，如何避免实现者误用泛化规则？
- **DEC-03-Q5**：两个字段分别命中**不同**合法 COMMIT 时，应接受、拒绝还是走特定失败路径？应返回什么失败码或拒绝原因？
- **DEC-03-Q6**：若增加验证步骤，其顺序相对 §6.6 步骤 5（digest/activation 绑定）与步骤 6（镜像校验）如何安排？
- **DEC-03-Q7**：是否需要新增 fixture 覆盖"相等 / 不等 / 异 COMMIT"三类向量？

### 6.6 推荐的规范修改位置
R3.2.6 §6.5 / §6.6、R3.2.4 §4.1.2 / §4.3.2、R3.2.9 §6.5 / §6.6；并同步 R3.1 §7.11 状态说明。修订需由维护者确认。

### 6.7 实现影响 / 测试要求
决定 Evidence Binder 的 digest 镜像校验逻辑与 DEC-04 的 `confirmed_record_digest` 来源。要求：相等、不等、各自命中不同合法 COMMIT 三类向量，含预期失败码。

### 6.8 当前状态
`BLOCKED`。规范内部张力未裁决；本文件不预设相等，也不预设无等值要求。

---

## 7. DEC-04 — E3 字段来源及身份映射

### 7.1 Decision ID
`DEC-04` — 状态 `BLOCKED`

### 7.2 问题描述
E3 Commit/Witness 八个字段的权威来源层未逐字段冻结；第 8 字段存在 `joint_decision` / `joint_decision_digest` 名称差异；身份映射存在历史表达与后续单射模型并存的效力问题。

### 7.3 关键原文证据

| # | 证据 | 原文位置 |
|---|---|---|
| E-13 | E3 Commit/Witness 为 8 字段：`commit_record_digest, commit_state, external_witness_id, witness_counter(镜像), witness_receipt, confirmed_record_digest, joint_decision, durability_level`；WitnessReceipt 为 L2 对象（12 字段） | R3.2.9 §11.2 L672 |
| E-14 | 同属 E3 的 8 字段表，第 8 字段写 `joint_decision_digest`（不是 `joint_decision` 对象）；`commit_record_digest` 标"不可变派生（帧计算）"；`durability_level` 标"是（payload）" | R3.2.4 §12.2 L787–794、§12.3 L811 |
| E-15 | `durability_level` 是 COMMIT payload 的必需 uint8 enum（0–4），签名主体为激活主体；不在 WITNESS_ACK 4 字段中 | R3.2.4 §4.1.1 L131–145、§4.3.1 L271–283 |
| E-16 | JointDecision 是独立 L2 对象（16 字段）；`joint_decision_digest = SHA-256(DOMAIN_JOINT_DECISION || jd_unsigned_bytes)`，是摘要不是签名 | R3.2.9 §7.2 L283、§7.3 L286–290、L303 |
| 旧式身份表达 | `external_witness_id == trust_root.witness_identity` | R3.2.4 §4.3.2 L289 |
| 后续单射模型 | `external_witness_map`：`external_witness_id → witness_id` **单射**，安装时校验；字段 3 经映射解析为字段 2 | R3.2.6 §6.4 L293、L298；R3.2.7 §6.2 L252–253 |
| 信任根约束 | `external_witness_map` 单射且值命中 `witness_identity`；`witness_keys` 全局唯一 | R3.2.9 §11.1 L662 |
| 不推进配置 | WITNESS_ACK 不推进配置/不构成 Commit Point | R3.2.4 §4.3.2 L294 |

### 7.4 完整八字段来源矩阵（原样保留 R3.1 §8.6）

| E3 字段（按 R3.2.9 §11.2） | 可能来源 | 当前证据 | 是否明确 | 待维护者裁决 |
|---|---|---|---|---|
| `commit_record_digest` | 内层 Receipt 字段 9 / 已验证 COMMIT 帧计算 | E-05 L255；E-14 L787 标"不可变派生（帧计算）" | 部分明确 | 持久化值取 Receipt 字段 9 还是 COMMIT 重算值；两者不等时如何处理 |
| `commit_state` | 仅 E3 持久化状态 | E-13 L672；无 WITNESS_ACK payload 来源 | **否** | 来源字段与生成规则（`UNKNOWN`/`TODO`） |
| `external_witness_id` | payload 逻辑字段 / 内层字段 3 / 信任根单射映射 | E-01、E-06、E-08 L318；R3.2.6 §6.4、R3.2.7 §6.2 L252–253、R3.2.9 §11.1 L662（§7.5 B） | 基本明确（两处逐字节相等；后续映射模型已定义） | 持久化时以 payload 解码值为准还是以信任根映射解析值为准；R3.2.4 §4.3.2 L289 的旧式相等表达与后续单射映射模型的替代关系/规范效力（§7.5 C） |
| `witness_counter`（镜像） | 内层字段 8（已验签）/ payload 外层镜像 | E-05 L254、E-07 L309、E-08 L318；R3.2.6 §6.3"单调只用内层值" | 部分明确 | E3 标注"镜像"是否指外层值；持久化应取内层已验签值还是外层值 |
| `witness_receipt` | payload 承载的 Receipt 原文字节 | E-07 L306/L309；承载形式见 DEC-01 | 否（依赖 DEC-01） | 持久化原始字节还是解码对象；与 Receipt 内层签名的关系 |
| `confirmed_record_digest` | payload 逻辑字段；可能与字段 9 相等 | E-01、E-07、E-08；见 DEC-03 | **否** | 等值关系与对应内层字段（DEC-03 裁决后回填） |
| `joint_decision` / `joint_decision_digest` | JointDecision 对象 / 其 SHA-256 摘要 / 已验证 COMMIT | E-13 L672 写 `joint_decision`；E-14 L793/L811 写 `joint_decision_digest`；E-16 | **否** | 字段名与持久化对象类型（摘要、完整对象或引用）必须二选一 |
| `durability_level` | 已验证 COMMIT payload 字段 | E-15（`SRC`）；E-14 L794 标"是（payload）" | 基本明确 | 是否允许 WITNESS_ACK 影响该值；R3.2.4 §4.3.2 L294 明确 WITNESS_ACK 不推进配置/不构成 Commit Point |

### 7.5 身份映射：历史表达与后续模型（须维护者确认效力）

**A. 历史版本表达**：R3.2.4 §4.3.2 L289 使用 `external_witness_id == trust_root.witness_identity`。

**B. 后续映射模型**（按原文分别核对）：
- R3.2.6 §6.4 L293/L298：`external_witness_map` 建立 `external_witness_id → witness_id` 单射，字段 3 经映射解析为字段 2；
- R3.2.7 §6.2 L252–253：`witness_id`（字段 2）须命中 Trust Root `witness_identity` 表的键；字段 3 经单射映射命中字段 2；
- R3.2.9 §11.1 L662：`external_witness_map` 单射且值命中 `witness_identity`。

**C. 尚待裁决**：后续规范已定义较完整的映射模型，但历史表达与后续模型之间的**替代关系、规范效力及兼容性**仍需维护者确认。本文件**不**把 R3.2.4 旧式表达认定为当前有效规则，**不**宣告其已正式废止，也**不**把后续模型描述为已解决全部问题。

### 7.6 维护者必须回答的问题

- **DEC-04-Q1**：E3 八个字段各自的权威来源层是哪一个（逐字段填写 §7.4 矩阵末列）？
- **DEC-04-Q2**：`commit_record_digest` 的权威来源是 Receipt 字段 9 还是 COMMIT 重算值？两者不等时如何处理？
- **DEC-04-Q3**：`commit_state` 的来源字段与生成规则是什么（`UNKNOWN`/`TODO` 需明确）？
- **DEC-04-Q4**：`witness_counter` 应采用内层已验签值还是外层镜像值？
- **DEC-04-Q5**：`witness_receipt` 应持久化原始字节、解码对象还是其他形式？（与 DEC-01 联动）
- **DEC-04-Q6**：`confirmed_record_digest` 如何与 DEC-03 裁决衔接？
- **DEC-04-Q7**：`joint_decision` 与 `joint_decision_digest` 的正式字段名和对象类型（摘要 / 完整对象 / 引用）二选一结果是什么？
- **DEC-04-Q8**：`durability_level` 的来源与更新约束是什么？是否明确禁止 WITNESS_ACK 影响该值？
- **DEC-04-Q9**：R3.2.4 §4.3.2 的历史身份相等表达与后续单射映射模型之间的规范效力、替代关系与兼容性如何处理？是否需要正式修订、废止或增加历史兼容说明？
- **DEC-04-Q10**：后续规范是否已足以确定运行时身份解析流程？是否还存在需要补充的映射唯一性或异常处理规则？
- **DEC-04-Q11**：上述映射写入哪个规范章节？是否需要与 §11.2 schema 计数表同步修订？

### 7.7 推荐的规范修改位置
R3.2.9 §11.2 增加"E3 字段来源"列；R3.2.4 §12.2/§12.3 同步字段名；身份映射效力说明写入 R3.2.4 §4.3.2 或新增 addendum；必要时新增 E3 schema addendum。修订需由维护者确认。

### 7.8 实现影响 / 测试要求
决定 E3 状态写入、恢复重建与存储结构映射；不得把未知来源字段硬编码为某协议字段；本请求**不**设计数据库迁移、**不**修改 E3 实现。要求：每个 E3 字段至少一条来源可追溯的恢复向量；字段名差异二选一后的 schema fixture；`joint_decision` 对象与 `joint_decision_digest` 摘要的对应关系向量。

### 7.9 当前状态
`BLOCKED`。依赖 DEC-01/DEC-02/DEC-03 裁决；字段名差异与身份映射历史表达效力须由维护者裁决。**不**因后续映射模型已定义而标记 `RESOLVED`。

---

## 8. 维护者回复模板

### 8.1 统一回复格式

每位维护者对每项 DEC 复制以下模板填写。**必须逐项回答 §4–§7 的全部编号问题**（可另附页，但须逐条对应编号）。

```
Decision ID:
最终选择:
规范依据:                      # 给出版本、章节、行号或正式裁决文件编号
被拒绝的候选及理由:              # 逐候选说明；无候选被拒时写"无"
需要修改的规范章节:
是否需要新增 fixture:           # 是/否；是则列出名称与生成责任人
预期失败码或异常行为:             # 对应各失败路径
向后兼容要求:                    # 含版本兼容说明（DEC-02/DEC-04 必填）
裁决人:
裁决日期:
是否正式批准:                    # 是/否；否须说明后续动作
```

若某项证据不足，可将"最终选择"填为 `NEEDS_FURTHER_EVIDENCE`，并**必须**补充：

```
缺失的证据:
由谁补充:
补充截止条件:
```

### 8.2 DEC-01 回复块（待填写）

```
Decision ID: DEC-01
最终选择:
规范依据:
被拒绝的候选及理由:              # 对应 §4.5 候选 A/B/C/D
需要修改的规范章节:
是否需要新增 fixture:
预期失败码或异常行为:             # 对应 DEC-01-Q6
向后兼容要求:
裁决人:
裁决日期:
是否正式批准:
# 若 NEEDS_FURTHER_EVIDENCE：缺失的证据 / 由谁补充 / 补充截止条件
```

### 8.3 DEC-02 回复块（待填写）

```
Decision ID: DEC-02
最终选择:                      # 对应 §5.4 解释 A/B/C/D
规范依据:
被拒绝的候选及理由:              # 逐解释说明
需要修改的规范章节:
是否需要新增 fixture:            # Q11 canonical byte fixture
预期失败码或异常行为:             # 对应 DEC-02-Q8
向后兼容要求:                    # 对应 DEC-02-Q10（R3.2.5 → R3.2.6+）
裁决人:
裁决日期:
是否正式批准:
# 若 NEEDS_FURTHER_EVIDENCE：缺失的证据 / 由谁补充 / 补充截止条件
```

### 8.4 DEC-03 回复块（待填写）

```
Decision ID: DEC-03
最终选择:                      # 相等 / 不相等 / NEEDS_FURTHER_EVIDENCE
规范依据:                      # 须说明 §6.5 泛化规则与 §6.6 L318 显式清单如何统一
被拒绝的候选及理由:
需要修改的规范章节:
是否需要新增 fixture:            # 对应 DEC-03-Q7
预期失败码或异常行为:             # 对应 DEC-03-Q5（异 COMMIT 情况）
向后兼容要求:
裁决人:
裁决日期:
是否正式批准:
# 若 NEEDS_FURTHER_EVIDENCE：缺失的证据 / 由谁补充 / 补充截止条件
```

### 8.5 DEC-04 回复块（待填写）

```
Decision ID: DEC-04
最终选择:                      # 逐字段来源 + joint_decision 二选一 + 身份映射效力
规范依据:
被拒绝的候选及理由:
需要修改的规范章节:
是否需要新增 fixture:            # 对应 §7.8
预期失败码或异常行为:
向后兼容要求:                    # 对应 DEC-04-Q9（历史身份表达）
裁决人:
裁决日期:
是否正式批准:
# 若 NEEDS_FURTHER_EVIDENCE：缺失的证据 / 由谁补充 / 补充截止条件
```

---

## 9. 裁决后的工作顺序

维护者正式答复后，按以下顺序推进。**本阶段交付不代表下列任何一步已经完成**：

1. **收到维护者正式答复**（每项 DEC 均有明确裁决或 `NEEDS_FURTHER_EVIDENCE` 及补充计划）。
2. **更新决策登记文档**：在 R3.1 基础上（或其正式继任文档）记录裁决依据与裁决人/日期。
3. **将已裁决项更新为 `RESOLVED`，保留裁决依据**；`NEEDS_FURTHER_EVIDENCE` 项保持 `BLOCKED`。
4. **对规范进行正式修订**：按 §4–§7 的"推荐修改位置"由维护者确认或调整。
5. **根据正式规范生成 canonical byte fixture**：fixture 必须由裁决后的规范派生，不得由实现方自拟。
6. **对编码、解码、签名和失败路径建立测试**：覆盖各 DEC 列出的失败码与边界。
7. **四项依赖全部满足后，重新评估 MVP-02-05-01 启动条件**（见 §10）。

---

## 10. MVP-02-05-01 启动门槛（原样保留 R3.1 §10）

在下列条件全部满足前，不得进入 MVP-02-05-01 的实现工作：

1. WITNESS_ACK 物理 payload schema 已由维护者裁决（DEC-01 `RESOLVED`）。
2. WitnessReceipt TLV 长度前缀与编码规则已由维护者裁决（DEC-02 `RESOLVED`）。
3. `confirmed_record_digest` 镜像关系已由维护者裁决（DEC-03 `RESOLVED`）。
4. E3 字段来源及映射规则已明确，字段名差异已消除（DEC-04 `RESOLVED`）。
5. 关键编码与验证规则已有**可复现 fixture**（由裁决结果派生，非实现方自拟）。
6. 对应规范文本已由维护者确认并落为正式修订。

**允许但不包装为启动**：不依赖上述未决项的独立准备工作（例如工具链整理、已有帧层代码的自检）可以进行，但不得称为 MVP-02-05-01 已启动，也不得借机固化任一候选解释。只要存在影响编码、签名、验证或持久化语义的未决项，相关实现即不得开始。

---

## 11. 原文核验清单（本阶段实际回读）

本文件**未仅复制 R3.1 摘要**，下列原文均重新回读并逐条定位行号：

| 规范 | 回读章节 / 行号 | 用于 |
|---|---|---|
| R3.2.4 | §4.1.2 L152–161（4 字段）；§4.3.2 L285–295、L289、L294（失败码/引用/旧式身份/不推进配置）；§5.3 L340、L374（payload_digest + DOMAIN_PAYLOAD）；§4.1.1 L131–145、§4.3.1 L271–283（durability_level）；§12.2 L787–794、§12.3 L811（E3 字段与名称差异） | DEC-01/03/04 |
| R3.2.5 | §6.2 L251–253（3 字符串）、L263（9 字段 canonical）；§6.3 L272（原文字节） | DEC-01/02 |
| R3.2.6 | §6.2 L243–267（12 字段、L262/L265 公式、L269 counter 镜像）；§6.4 L288–302（L293/L298 单射）；§6.5 L304–309（L306/L307/L309）；§6.6 L311–320（L318 显式清单）；§10 L633/L634（域常量） | DEC-01/02/03/04 |
| R3.2.7 | §6.2 L252–255（4 字符串延续）、L266/L269（canonical） | DEC-02/04 |
| R3.2.8 | §6.2 L258–261（4 字符串延续）、L272/L275（canonical） | DEC-02/04 |
| R3.2.9 | §6.2 L227–230（压缩表 + L230 公式）；§6.5 L238–239、§6.6 L242（泛化镜像）；§7.2 L283、§7.3 L286–290、L303（JD 摘要）；§10.1 L633/L634（域常量）；§11.1 L662（映射约束）；§11.2 L665–679（L672 E3 八字段） | DEC-01/02/03/04 |
| R3.1 | §2.1 E-01～E-16；§2.2 源码/fixture 核对；§8.6 完整八字段矩阵；§9 依赖关系；§10 启动门槛 | 全部（结构继承） |

对原文不能确定的地方已在对应 DEC 中标为 `UNKNOWN` / `TODO`，未作推测。

---

## 12. 状态汇总与未完成项

| Decision ID | 状态 | 阻塞原因 |
|---|---|---|
| DEC-01 | `BLOCKED` | 物理编码与 canonical byte 构造无唯一依据（9 项未决） |
| DEC-02 | `BLOCKED` | `uint16 BE` / `uint32 BE` 层次关系原文未唯一确定；四候选互斥 |
| DEC-03 | `BLOCKED` | §6.5 泛化镜像规则与 §6.6 L318 显式清单未列，规范内部张力未裁决 |
| DEC-04 | `BLOCKED` | 依赖 DEC-01/02/03；字段名差异与身份映射历史表达效力未裁决 |

**未完成事项**：四项决策全部待维护者逐项回答；裁决后才可生成规范修订、canonical fixture 与测试。本请求不解决任何协议问题。

**研究状态**：`BLOCKED_PENDING_PROTOCOL_OWNER_DECISIONS`。本阶段**未进入** MVP-02-05-01。

---

## 13. 范围与边界声明

- 本文件**是**裁决请求，供维护者逐项填写 §8 模板；**不是**协议规范、**不是**已裁决结论。
- **未修改** R3.1 决策登记文档、R3.2.4～R3.2.9 历史规范、任何源码/测试/fixture。
- **未实现** TLV encoder/decoder，**未生成**任何假定协议格式的 canonical bytes，**未把**任何 DEC 标为 `RESOLVED`。
- **未启动** MVP-02-05-01；§10 启动门槛原样保留。
- 字节长度 164/188、172/196、142/166、150/174 为 `ARCH` 内联复算结果，仅供候选比较，非实测、非冻结协议长度。
- 本阶段**未运行项目测试**（`TEST-RUN`：无）。

---

## 14. FINAL STATUS

文档交付：`READY_FOR_INDEPENDENT_REVIEW`

研究状态：`BLOCKED_PENDING_PROTOCOL_OWNER_DECISIONS`

提交推送后立即停止，等待独立审查；**不得自动进入 MVP-02-05-01**。
