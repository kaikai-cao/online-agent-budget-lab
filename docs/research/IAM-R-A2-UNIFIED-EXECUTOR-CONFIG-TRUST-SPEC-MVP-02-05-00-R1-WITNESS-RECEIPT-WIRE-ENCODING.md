# IAM-R-A2 Unified Executor Config Trust — MVP-02-05-00-R2 / R2.1

# Witness Receipt Wire Encoding — Evidence Correction Report

> **文档性质：证据审查报告，不是冻结协议规范。** 本文件修订并取代 MVP-02-05-00-R1（保留为提交 `e2382d6f…` 的历史记录）。R2 纠正独立审查发现的三类证据错误；**R2.1** 在同一分支追加修订第二轮审查的三处问题（payload 逻辑字段层次、HOLD-1 字段集合表述、`confirmed_record_digest` 规范张力），不推翻 R2 的长度分析、不重开两个已确认镜像关系、不做大规模考古。**不预设 `uint16` 或 `uint32` 谁正确、不把 E3 持久化状态字段当成 WITNESS_ACK payload 逻辑字段或帧头字段、不解除任何未解决的协议 HOLD**。
>
> 本阶段**未实现任何代码**、**未修改任何既有规范/源码/测试**、**未运行项目测试**、**未进入 MVP-02-05-01**。所有字节示例为本文内联复算（`ARCH`），不对应任何 fixture。

---

## 1. 适用范围与非目标

### 1.1 适用范围
针对 R1 的三处证据错误，基于历史原文做定向修订：
1. **R2-A**：重新分析 `uint16 BE` / `uint32 BE` 长度前缀的**编码层次**，不在两种解释间预先选边。
2. **R2-B**：重算全部字节示例，明确 R1 的 `164B/188B` 仅在一种候选解释下成立。
3. **R2-C**：恢复 R3.2.6 §6.5/§6.6 已明确的 `external_witness_id`↔字段 3、`witness_counter`↔字段 8 镜像关系。
4. **R2-D**：把 WITNESS_ACK 物理帧、payload、内层 Receipt、验证后 evidence、E3 持久化状态五个层次分开。

### 1.2 非目标
- 不重新设计 Witness Receipt，不改变其安全语义，不扩展 Evidence Qualification。
- 不进入 MVP-02-05-01（Receipt Decoder 实现）。
- 不修改 R3.2.4–R3.2.10 主规范、MVP-02-00 至 MVP-02-04-01 补充件、`src/**`、`tests/**`、README 或项目配置。
- 不把设计倾向写成"已冻结"，不把复算写成"测试已运行"，不把 E3 状态字段写成物理帧 Schema。

---

## 2. 固定基线与 Git 门禁（本阶段）

| 项 | 值 | 核验结果 |
|---|---|---|
| 固定 BASE / PARENT | `e2382d6f0a6ffc426218f058a7e56703ca622608` | `SRC` `cat-file -t` = commit |
| BASE parent | `f2c7dc894f60b9599f967a30127828ee4db648d7` | `SRC` `rev-parse BASE^1` 一致 |
| BASE 名称 | MVP-02-05-00-R1 — BLOCKED Evidence Report | — |
| 目标分支 | `iam-mvp-02-05-00-r1-wire-encoding-addendum` | `SRC` 本地 HEAD = BASE |
| 目标 worktree | `D:/Research/online-agent-budget-lab-iam-mvp-02-05-00-r1` | `SRC` HEAD = BASE、clean |
| `ls-remote` 分支 SHA | `e2382d6f0a6ffc426218f058a7e56703ca622608` | `SRC` 与 BASE 一致 |
| 目标文件在 BASE | 存在，blob `d1711f0bb5706d99071bfde8473233e9b4f4b480` | `SRC` `cat-file -e` 通过 |
| 其他 worktree 占用目标分支 | 无 | `SRC` `worktree list` 核验通过 |
| 其他 12 个 worktree / 主工作区 | 全部 clean | `SRC` 只读检查，未修改/未清理 |

证据分级：`SRC` = 历史规范/源码直接定义或 Git 事实；`ARCH` = 由明确规则推导的架构/字节计算；`TEST` = 现有测试源码覆盖；`TEST-RUN` = 实际运行测试（本阶段无）；`UNKNOWN` = 冻结语料无法确定；`TODO` = 需规范维护者裁决/未来实现。

---

## 3. 相对 R1 的三处修正摘要

| # | R1 的错误结论 | R2 修正 | 证据 |
|---|---|---|---|
| 1 | §5.2 断言 uint16 与 uint32 是"同一个长度字段"、"不存在两层解释空间"，并倾向性裁决 u32be 权威 | 撤回"同一字段"断言。两种写法**描述不同层次是可能的**；原文不足以唯一确定层次归属；保留 HOLD-2 为 `BLOCKED — SPECIFICATION OWNER DECISION REQUIRED` | R3.2.5–8 字段表 + canonical 规则同节并存；R2-A §5 |
| 2 | §11 把 `external_witness_id`↔字段 3 标 BLOCKED，称"无任何文本指明逐字节相等" | 恢复为 `SRC` 明确的逐字节镜像：R3.2.6 §6.6 步 6、§6.5 L309、§6.4 | R3.2.6 L309/L318；R2-C §9 |
| 3 | §4/§11 把 R3.2.4 §4.1.2 的 4 字段与 R3.2.9 §11.2 的 8 字段 E3 对象当作"同一物理 Schema 冲突" | 分离为不同抽象层：前者是 WITNESS_ACK **payload 逻辑字段**（L1，非帧头字段），后者是 E3 持久化状态对象；"4 vs 8"不是 Schema 冲突 | R3.2.9 §11.2 L668–679；R2.1 §10 层次修正 |

R1 中仍然成立的结论（12 字段语义、DOMAIN 常量、字段 12 排除、职责边界、HOLD-1）予以保留。

---

## 4. 历史定义逐项差异表（修订 R1 §3）

核对来源：`R3.2.4 §4.1.2/§4.3.2`、`R3.2.5 §6.2`、`R3.2.6 §6.2/§6.4/§6.5/§6.6`、`R3.2.7 §6.2`、`R3.2.8 §6.2`、`R3.2.9 §6.2/§7.2/§7.3/§8.9/§10.1/§11.2`、`R3.2.10`；`canonical.py`、`iam_ccj.py`、`iam_ccj_writer_signature.py`。均为 `SRC` 只读读取。

| # | 定义项 | 历史版本定义 | R3.2.9 定义 | 当前源码/测试 | R2 裁决 |
|---|---|---|---|---|---|
| 1 | 字符串字段长度前缀（字段表"编码"列） | R3.2.5 L251–253 / R3.2.6 L248–251 / R3.2.7 L252–255 / R3.2.8 L258–261：`opaque UTF-8，长度前缀 uint16 BE`，1–128 字节 | §6.2 L228 压缩为字段语义清单，**未列编码列**，故无 uint16 写法 | 无 Receipt 编解码实现 | `UNKNOWN`：uint16 的层次归属未定，见 §5 |
| 2 | TLV 长度前缀（canonical 规则/签名公式） | 同节 canonical 规则 #1：`tag(uint8,i)||length(uint32 BE,4字节)||value`；公式 `concat(tag(u8,i)||len(u32be)||value…)` | §6.2 L230、§7.3 L288、§8.9.2 L532 全部 `len(u32be)` | 无 Receipt 编码器/字节 fixture；CCJ 帧头另用 u32BE（`iam_ccj.py` L92） | 写法定，`SRC`；是否等于字段表 uint16 的位置 → §5 `UNKNOWN` |
| 3 | canonical 规则对字符串 value 的说明 | R3.2.5 L264 / R3.2.6 L263 / R3.2.7 L267 / R3.2.8 L273：`witness_id` 等 value 为 UTF-8 字节，禁止 NUL，长度 1–128 | §6.2 继承 | 无 | `SRC`：这是判断长度层次的关键句，见 §5.4 |
| 4 | Receipt 原文字节承载形式 | R3.2.5 L272：`原文字节（长度前缀+10字段规范化对象）`；R3.2.6 L306：`原文字节（12字段规范化对象）` | §6.2 仅 12 字段语义；§11.2 L676 列 L2 对象 | Parser 只留 raw payload；Writer 验签只验帧体 | `BLOCKED`（HOLD-1）：措辞"原文字节"与"规范化对象"仍未统一 |
| 5 | WITNESS_ACK payload 逻辑字段集合 | R3.2.4 §4.1.2 L154–161：4 必需字段 + 禁止配置字段；R3.2.6 §6.5 L306 同 | §11.2 L672 是 **E3 持久化状态 8 字段**，非 payload 逻辑字段 | 无 payload 逻辑字段解析器（Parser 只留 raw payload） | **层次修正**：二者不同层，非"4 vs 8 冲突"；payload 逻辑字段 ≠ 帧头字段，见 §10 |
| 6 | `external_witness_id` 镜像 | R3.2.4 §4.1.2 L156：匹配 `trust_root.witness_identity`（旧义）；R3.2.6 §6.4：经 `external_witness_map` 单射解析到字段 2 | §6.4 L236 继承单射绑定 | 无 | `SRC` 逐字节镜像（R3.2.6 §6.6 L318），见 §9 |
| 7 | `witness_counter` 镜像 | R3.2.6 §6.2 L269 / §6.3 L286 / §6.5 L309 / §6.6 L318：外层降为派生镜像，须等于内层字段 8 | §6.3 L233 继承 | 无 | `SRC` 逐字节镜像，见 §9 |
| 8 | `confirmed_record_digest` 语义 | R3.2.4 §4.1.2 L159：命中某已验证 COMMIT 的 `record_digest` | §6.5 L306 列为 payload 外层字段、L309 泛化镜像规则；§6.6 步 6 显式清单只列两个镜像 | 无 | `UNKNOWN`：存在规范内部张力（§9.1）——§6.5 泛化规则可能覆盖但未点名字段 9、§6.6 显式清单未列；既不预设相等也不预设无等值要求 |
| 9 | `DOMAIN_WITNESS_RECEIPT` | R3.2.4 §10：`IAM2-WITNESS-RECEIPT-v1\0`，24 字节 | §10.1 L639 精确 hex | 源码无此常量 | `SRC` 值可确定；源码装配 `TODO` |
| 10 | 字段缺失/额外/重复/非规范编码失败行为 | R3.2.5 §6.2#3 / R3.2.6 §6.2#3：`WITNESS_RECEIPT_FIELD_INVALID`；未知字段 fail closed | §6.2 继承 | 无 | 内层语义 `SRC`；物理层 `BLOCKED` |

---

## 5. R2-A — 长度前缀层次分析（核心修订）

### 5.1 必须区分的四个层次

| 层 | 名称 | 结构 | 相关原文 |
|---|---|---|---|
| A | TLV 外层长度 | `tag(uint8) || outer_length(?) || value` | 各版本 canonical 规则 #1 |
| B | 字符串字段内部长度 | `inner_string_length(?) || UTF8_bytes` | 字段表"编码"列 `opaque UTF-8，长度前缀 uint16 BE` |
| C | 固定宽度二进制字段 | `raw fixed-width bytes`（uint8/uint64/raw32/raw64） | canonical 规则 #2"其余字段 length 固定" |
| D | 整体 unsigned 编码与签名输入 | `witness_unsigned_bytes = concat(…)`；`DOMAIN || unsigned` | 各版本公式 |

**关键观察（`SRC`）**：字段表"编码"列只对 4 个 `opaque UTF-8` 字符串字段写"长度前缀 uint16 BE"，对 uint64/raw32/uint8 字段**没有**写长度前缀（R3.2.6 L247–258）；而 canonical 规则 #1 给**所有 11 个字段**（含 uint64/raw32/uint8）统一写 `length(uint32 BE, 4 字节)`，规则 #2 并说明"其余字段 `length` 固定：`uint8=1`、`uint64=8`、digest=32"（R3.2.6 L262–263）。这两个描述是否落在同一字节位置，**原文从未明示**。

### 5.2 解释 A：`uint16 BE` 是 TLV 外层长度，`uint32 BE` 是另一层或公式错误

1. **支持原文**：字段表"编码"列是该字段的编码定义，直接写 `opaque UTF-8，长度前缀 uint16 BE`（R3.2.5 L251–253、R3.2.6 L248–251）。若按字面理解"该字段编码 = uint16 长度前缀 + UTF-8 字节"，则 u16 处于 tag 之后的外层。
2. **反对原文**：canonical 规则标注"**精确**"，且 #1 的 `length(uint32 BE, 4 字节)` 对 11 字段统一；若外层是 u16，则 uint64/raw32 字段也应有 u16 外层前缀，但字段表对这些字段未写任何长度前缀——规则 #1 与字段表无法同时按字面成立。签名公式（R3.2.6 L265 等）一律 `len(u32be)`，无 u16 版本。
3. **字符串 value 定义**：`value = UTF8_bytes`（裸字节，1–128）。
4. **固定宽度二进制字段**：按字段表编码为裸 uint8/uint64/raw32；若外层 u16，则每个 TLV 前 3 字节为 `tag||u16len`。
5. **unsigned bytes 影响**：见 §8.3（164B→142B 示例）。
6. **签名输入影响**：`DOMAIN(24) + 142B = 166B`（示例值），与 R1 的 188B 不同。
7. **编码器/测试/兼容性负担**：`src/**`/`tests/**` 无 Receipt TLV 编码器或字节 fixture（`ARCH` 核查）；CCJ 帧头 struct 的 u32BE（`iam_ccj.py` L92）是帧层字段，非 Receipt 层，**不构成 u16 读法的兼容性证据**。未发现已部署 u16 接收方（`UNKNOWN`：未做部署面审计）。

### 5.3 解释 B：`uint32 BE` 是 TLV 外层长度，`uint16 BE` 是字符串 value 内部长度

1. **支持原文**：canonical 规则 #1 标"精确"且全字段统一 u32be；字段表只对字符串字段写 uint16——这与"uint16 是 opaque 字符串类型自带的内部前缀、非泛型 TLV 外层"一致；撤销对象字段表同样只对字符串字段写 uint16（R3.2.9 §8.9 L510–525），公式统一 `len(u32be)`（L532），全协议族同构。
2. **反对原文**：canonical 规则 #2 明说字符串 `value` 为 UTF-8 字节、长度 1–128（R3.2.6 L263）；若 value 内含 2 字节 uint16 前缀，则实际 value 为 2–130 字节，与"value 为 UTF-8 字节、1–128"字面冲突。规则 #1 直接写 `|| value`，未说明字符串 value 还需内部前缀。
3. **字符串 value 定义**：`value = uint16be(len(UTF8_bytes)) || UTF8_bytes`；外层 `outer_length = len(value) = 2 + len(UTF8_bytes)`。
4. **固定宽度二进制字段**：`value` 为裸 uint8/uint64/raw32，无内部前缀，外层 u32be。
5. **unsigned bytes 影响**：见 §8.4（164B→172B 示例）。
6. **签名输入影响**：`DOMAIN(24) + 172B = 196B`（示例值）。
7. **编码器/测试/兼容性负担**：同解释 A，无实现、无 fixture、无已部署证据（`UNKNOWN`）。

### 5.4 解释 C：字段表 `uint16 BE` 是历史描述错误，`uint32 BE` 是唯一外层长度（R1 的倾向性裁决）

1. **支持原文**：canonical 规则标"精确"、跨 5 版本稳定、跨全协议族（JD §7.3、撤销 §8.9.2、Trust Root §11.5.1）一致；源码无任何 uint16 实现。
2. **反对原文**：审查明确禁止"仅凭公式更精确/跨版本出现更多/其他协议族也这么写"直接废止字段定义；字段表"编码"列是字段定义的一部分，在 R3.2.5–8 四个版本中稳定复制，不呈偶发笔误特征；且 R3.2.6 的 canonical 规则 #2 特意区分了"字符串 value 为 UTF-8 字节"与"其余字段 length 固定"，这一区分在解释 C 下变得多余（因 u32be 已覆盖所有字段）。
3. **字符串 value 定义**：`value = UTF8_bytes`（裸字节，1–128）。
4. **固定宽度二进制字段**：裸字节，外层 u32be。
5. **unsigned bytes 影响**：同 §8.2 的 164B 示例。
6. **签名输入影响**：同 §8.2 的 188B。
7. **编码器/测试/兼容性负担**：无实现、无 fixture；但"无实现"不等于"可任意裁决"，见 §5.6。

### 5.5 其他可由原文支持的解释

- **解释 D（两层皆为真，分属不同抽象）**：字段表描述的是**逻辑 schema 字段的类型编码**（opaque 字符串按类型自带 uint16 内部长度），canonical 规则描述的是**序列化字节流的 TLV 外层封装**（u32be）。这是解释 B 的具体化，指出两处文字并非互相废止，而是"类型层"与"封装层"各写一次。支持：字段表只对字符串写 uint16；反对：同一文档未在两处之间建立层次标注。
- **解释 E（u16 与 u32 均指外层，但 u32 是笔误）**：与解释 A 同类，反向把 u16 当权威。支持：字段表字面；反对：签名公式、全协议族、canonical"精确"标注均指向 u32be。

### 5.6 R2-A 结论：保留 HOLD

**必须回答的问题**：R3.2.6 §6.2 字段表的 `opaque UTF-8，长度前缀 uint16 BE` 是否明确指向 TLV 外层长度？

- **回答**：**否，原文未明确指向**。字段表写的是"编码"列，未出现"tag 之后的 length"或"TLV 外层"字样；canonical 规则 #1 才明确写 `tag(uint8,i)||length(uint32 BE,4字节)||value`。两者是否落同一字节位置，需规范维护者裁决。
- **是否有足够历史证据证明它是字符串 value 内部长度**：**不足以唯一证明**。解释 B/D 有"只给字符串写 uint16"的同构证据，但与 canonical 规则 #2"value 为 UTF-8 字节、1–128"字面张力未消解。
- **结论**：`BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`。四种解释在字节层互斥（见 §8），**R2 不选择其中任何一种作为冻结协议**。

---

## 6. 12 字段逻辑结构（语义层，`SRC`）

以 R3.2.9 §6.2 L228 为基准，字段语义与取值约束可确定；**编码宽度/层次未定**（§5）：

| # | 字段 | 类别 | 约束（`SRC`） |
|---|---|---|---|
| 1 | `witness_receipt_version` | unsigned | uint8 = `1` |
| 2 | `witness_id` | unsigned | opaque UTF-8，1–128 字节，无 NUL；等于 `trust_root.witness_identity`（R3.2.6 L248） |
| 3 | `external_witness_id` | unsigned | opaque UTF-8，1–128 字节；经 `external_witness_map` 单射命中字段 2（§6.4） |
| 4 | `witness_key_id` | unsigned | opaque UTF-8，1–128 字节；属字段 2 的密钥表、未撤销、有效期内 |
| 5 | `activation_id` | unsigned | opaque UTF-8，1–128 字节，非空；仅 `==` 比较 |
| 6 | `activation_sequence` | unsigned | uint64 BE；与 COMMIT 相等 |
| 7 | `config_version` | unsigned | uint64 BE；与 COMMIT 相等 |
| 8 | `witness_counter` | unsigned | uint64 BE，受内层签名保护；per `witness_id` 前缀内单调 |
| 9 | `commit_record_digest` | unsigned | raw 32 字节；唯一命中某已验证 COMMIT 的 `record_digest` |
| 10 | `joint_decision_digest` | unsigned | raw 32 字节；等于被确认 COMMIT 的派生摘要（§7.3） |
| 11 | `witness_decision` | unsigned | uint8 enum：`1=WITNESS_CONFIRMED`、`2=WITNESS_DISPUTED`；其它 fail closed |
| 12 | `witness_signature` | 签名 | Ed25519 raw 64 字节；**不进入 unsigned bytes** |

字段顺序固定 1→11，禁止跳过/重排/缺失/重复/乱序/未知 tag/尾随字节（`ARCH`，由 R3.2.6 §6.2 编码纪律与 §6.5 fail-closed 推导；物理层解码实现 `TODO`）。

---

## 7. 完整签名输入公式（语义层可确定；字节布局待裁决）

```
witness_unsigned_bytes = concat( TLV(field_i) for i = 1..11 )     # TLV(field_i) 布局见 §5，未定
witness_signature_input = DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes
witness_signature       = Ed25519(witness_sk, witness_signature_input)   # 字段 12，raw 64 字节
```

`SRC`：R3.2.9 §6.2 L230、§10.1 L639；R3.2.6 §6.2 L265。**字段 12 完全排除在 `witness_unsigned_bytes` 之外**——它是被验证对象，不是被签对象。R1 曾写出 `concat(tag(u8,i)||len(u32be)||value(field_i))` 的确定公式；R2 将其降级为**候选 A/C 的写法**，因为 §5 表明该布局尚未唯一确定。

---

## 8. R2-B — 全部字节示例重算（`ARCH`，非 `TEST-RUN`）

> 以下字节由本文按 §5/§6/§7 规则内联复算（Python 标准库 `struct.pack`），属 `ARCH`，**不是** `TEST-RUN`，不对应任何 fixture、未运行项目测试。

### 8.1 `DOMAIN_WITNESS_RECEIPT`（`SRC` + 复算一致）
- 文本 `IAM2-WITNESS-RECEIPT-v1\0`，长度 **24 字节**。
- hex：`49 41 4d 32 2d 57 49 54 4e 45 53 53 2d 52 45 43 45 49 50 54 2d 76 31 00`
- 与 R3.2.9 §10.1 L639 逐字节一致。

### 8.2 字段取值示例（语义层；与 R1 相同）
| # | 字段 | value | UTF-8/value 字节数 |
|---|---|---|---|
| 1 | version | `01` | 1 |
| 2 | witness_id | `77 2d 31`（"w-1"） | 3 |
| 3 | external_witness_id | `65 78 74 2d 77 2d 31`（"ext-w-1"） | 7 |
| 4 | witness_key_id | `77 6b 2d 31`（"wk-1"） | 4 |
| 5 | activation_id | `61 63 74 2d 31`（"act-1"） | 5 |
| 6 | activation_sequence | uint64 BE = 1 | 8 |
| 7 | config_version | uint64 BE = 2 | 8 |
| 8 | witness_counter | uint64 BE = 1 | 8 |
| 9 | commit_record_digest | `00 01 … 1f` | 32 |
| 10 | joint_decision_digest | `20 21 … 3f` | 32 |
| 11 | witness_decision | `01`（CONFIRMED） | 1 |
| 12 | witness_signature | 未给出（签名输入依赖私钥） | 64 |

### 8.3 候选 A — 外层 u32be，字符串 value 不含内部 u16（R1 的 164/188 适用前提）
逐字段 TLV：`f_i = tag(u8) || u32be(len(value)) || value`，字符串 `value = UTF8_bytes`。

| f | 字段 | 类别 | utf8 | value | TLV 字节 | TLV hex |
|---|---|---|---|---|---|---|
| 1 | version | uint8 | 1 | 1 | 6 | `01 00 00 00 01 01` |
| 2 | witness_id | str | 3 | 3 | 8 | `02 00 00 00 03 77 2d 31` |
| 3 | external_witness_id | str | 7 | 7 | 12 | `03 00 00 00 07 65 78 74 2d 77 2d 31` |
| 4 | witness_key_id | str | 4 | 4 | 9 | `04 00 00 00 04 77 6b 2d 31` |
| 5 | activation_id | str | 5 | 5 | 10 | `05 00 00 00 05 61 63 74 2d 31` |
| 6 | activation_sequence | u64 | 8 | 8 | 13 | `06 00 00 00 08 00 00 00 00 00 00 00 01` |
| 7 | config_version | u64 | 8 | 8 | 13 | `07 00 00 00 08 00 00 00 00 00 00 00 02` |
| 8 | witness_counter | u64 | 8 | 8 | 13 | `08 00 00 00 08 00 00 00 00 00 00 00 01` |
| 9 | commit_record_digest | raw32 | 32 | 32 | 37 | `09 00 00 00 20 00 01 … 1f` |
| 10 | joint_decision_digest | raw32 | 32 | 32 | 37 | `0a 00 00 00 20 20 21 … 3f` |
| 11 | witness_decision | uint8 | 1 | 1 | 6 | `0b 00 00 00 01 01` |

unsigned 逐字节 hex：
```
01 00 00 00 01 01 02 00 00 00 03 77 2d 31 03 00 00 00 07 65 78 74 2d 77 2d 31
04 00 00 00 04 77 6b 2d 31 05 00 00 00 05 61 63 74 2d 31 06 00 00 00 08 00 00 00 00 00 00 00 01
07 00 00 00 08 00 00 00 00 00 00 00 02 08 00 00 00 08 00 00 00 00 00 00 00 01
09 00 00 00 20 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
0a 00 00 00 20 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f
0b 00 00 00 01 01
```
- `witness_unsigned_bytes` = **164 B**；`DOMAIN` = 24 B；`signature_input` = **188 B**。
- 字段 12（64 B 签名）不在上述 164 B 内。

### 8.4 候选 B — 外层 u32be，字符串 value 含内部 uint16 前缀
逐字段 TLV：`f_i = tag(u8) || u32be(len(value)) || value`；字符串 `value = u16be(len(UTF8)) || UTF8_bytes`。

| f | 字段 | utf8 | value（含内部 u16） | TLV 字节 | TLV hex |
|---|---|---|---|---|---|
| 1 | version | 1 | 1 | 6 | `01 00 00 00 01 01` |
| 2 | witness_id | 3 | 5 | 10 | `02 00 00 00 05 00 03 77 2d 31` |
| 3 | external_witness_id | 7 | 9 | 14 | `03 00 00 00 09 00 07 65 78 74 2d 77 2d 31` |
| 4 | witness_key_id | 4 | 6 | 11 | `04 00 00 00 06 00 04 77 6b 2d 31` |
| 5 | activation_id | 5 | 7 | 12 | `05 00 00 00 07 00 05 61 63 74 2d 31` |
| 6 | activation_sequence | 8 | 8 | 13 | `06 00 00 00 08 00 00 00 00 00 00 00 01` |
| 7 | config_version | 8 | 8 | 13 | `07 00 00 00 08 00 00 00 00 00 00 00 02` |
| 8 | witness_counter | 8 | 8 | 13 | `08 00 00 00 08 00 00 00 00 00 00 00 01` |
| 9 | commit_record_digest | 32 | 32 | 37 | `09 00 00 00 20 00 01 … 1f` |
| 10 | joint_decision_digest | 32 | 32 | 37 | `0a 00 00 00 20 20 21 … 3f` |
| 11 | witness_decision | 1 | 1 | 6 | `0b 00 00 00 01 01` |

unsigned 逐字节 hex（字符串字段前 3 字节后多出 `00 03/00 07/00 04/00 05` 内部前缀）：
```
01 00 00 00 01 01 02 00 00 00 05 00 03 77 2d 31 03 00 00 00 09 00 07 65 78 74 2d 77 2d 31
04 00 00 00 06 00 04 77 6b 2d 31 05 00 00 00 07 00 05 61 63 74 2d 31 06 00 00 00 08 00 00 00 00 00 00 00 01
07 00 00 00 08 00 00 00 00 00 00 00 02 08 00 00 00 08 00 00 00 00 00 00 00 01
09 00 00 00 20 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
0a 00 00 00 20 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f
0b 00 00 00 01 01
```
- `witness_unsigned_bytes` = **172 B**；`DOMAIN` = 24 B；`signature_input` = **196 B**。

### 8.5 解释 A — 外层 u16be，字符串 value 不含内部前缀
逐字段 TLV：`f_i = tag(u8) || u16be(len(value)) || value`。

| f | 字段 | utf8 | value | TLV 字节 | TLV hex |
|---|---|---|---|---|---|
| 1 | version | 1 | 1 | 4 | `01 00 01 01` |
| 2 | witness_id | 3 | 3 | 6 | `02 00 03 77 2d 31` |
| 3 | external_witness_id | 7 | 7 | 10 | `03 00 07 65 78 74 2d 77 2d 31` |
| 4 | witness_key_id | 4 | 4 | 7 | `04 00 04 77 6b 2d 31` |
| 5 | activation_id | 5 | 5 | 8 | `05 00 05 61 63 74 2d 31` |
| 6 | activation_sequence | 8 | 8 | 11 | `06 00 08 00 00 00 00 00 00 00 01` |
| 7 | config_version | 8 | 8 | 11 | `07 00 08 00 00 00 00 00 00 00 02` |
| 8 | witness_counter | 8 | 8 | 11 | `08 00 08 00 00 00 00 00 00 00 01` |
| 9 | commit_record_digest | 32 | 32 | 35 | `09 00 20 00 01 … 1f` |
| 10 | joint_decision_digest | 32 | 32 | 35 | `0a 00 20 20 21 … 3f` |
| 11 | witness_decision | 1 | 1 | 4 | `0b 00 01 01` |

- `witness_unsigned_bytes` = **142 B**；`DOMAIN` = 24 B；`signature_input` = **166 B**。

### 8.6 解释 B/A2 — 外层 u16be + 字符串内部 u16（第四种，完整性列出）
字符串 value = `u16be(len) || UTF8`；外层 u16be。TLV 示例：`f2 = 02 00 05 00 03 77 2d 31`（10 B）、`f3 = 03 00 09 00 07 65 78 74 2d 77 2d 31`（14 B）。
- `witness_unsigned_bytes` = **150 B**；`DOMAIN` = 24 B；`signature_input` = **174 B**。

### 8.7 四种候选的长度汇总与 164/188 的适用前提

| 候选 | 外层宽度 | 字符串内部前缀 | unsigned | DOMAIN | signature_input |
|---|---|---|---|---|---|
| A（R1 采用） | u32be (4B) | 无 | **164 B** | 24 B | **188 B** |
| B | u32be (4B) | 有 (u16) | 172 B | 24 B | 196 B |
| 解释 A | u16be (2B) | 无 | 142 B | 24 B | 166 B |
| 解释 B/A2 | u16be (2B) | 有 (u16) | 150 B | 24 B | 174 B |

**明确结论**：R1 的 `164B/188B` **只适用于候选 A**（外层 u32be 且字符串 value 不含内部 u16），不是"唯一正确的字节长度"。四种候选两两互斥（前缀位置/宽度不同导致后续字节错位），Ed25519 输入不同 → 签名结果不同。这正是 HOLD-2 必须保留的原因。

### 8.8 字符串长度边界示例与冲突反例
- 边界：`witness_id = "w-1"` → UTF-8 3 字节；R3.2.6 约束 1–128 字节，128 合法、129 违规、空串违规（编码纪律 #3）。含内部 u16 时 value 为 5 字节，外层 length 写 5（候选 B）。
- 长度前缀冲突反例（同一字段 `tag=02`，value=`77 2d 31`）：
  - 候选 A：`02 00 00 00 03 77 2d 31`（7 B）
  - 候选 B：`02 00 00 00 05 00 03 77 2d 31`（9 B）
  - 解释 A：`02 00 03 77 2d 31`（5 B）
  - 解释 B/A2：`02 00 05 00 03 77 2d 31`（7 B）
- 外层镜像不一致反例（概念，非物理字节）：内层字段 8 `witness_counter=1`、外层 `=2` → `WITNESS_COUNTER_MISMATCH` → S7（`SRC` R3.2.6 §6.3 L286）。
- 字段 12 排除验证：上述所有 unsigned hex 均止于 `0b …`（字段 11），不含 tag `0c`；64 字节 `witness_signature` 仅作为 `Ed25519` 输出附加，**不进入** `witness_unsigned_bytes`。
- 完整 WITNESS_ACK payload 示例：`BLOCKED`（HOLD-1，§11）。

---

## 9. R2-C — 镜像关系裁决表（修订 R1 §11）

主要依据：R3.2.6 §6.5（L306/L309）、§6.6（L318）、§6.4（L298）；R3.2.9 §6.5/§6.6。

| 外层字段 | 内层字段 | 历史原文（`SRC`） | 关系 | 缺失行为 | 不一致行为 | 当前结论 | 证据等级 |
|---|---|---|---|---|---|---|---|
| `external_witness_id` | 字段 3 | R3.2.6 L309"外层镜像字段必须与内层对应值逐字节相等"；L318"校验外层镜像 `external_witness_id`、`witness_counter` 等于内层字段 3、8" | **逐字节镜像**（派生）+ 经 §6.4 单射解析到字段 2 | `MISSING_WITNESS_FIELD` / fail closed（R3.2.4 §4.3.2） | `WITNESS_IDENTITY_MISMATCH` → S7（§6.3 L282） | **已明确**（R1 误标 BLOCKED） | `SRC` |
| `witness_counter` | 字段 8 | R3.2.6 L269"外层降为派生镜像，必须与内层字段 8 相等"；L286；L318 | **逐字节镜像**（派生）；单调性只用内层已验签值 | `MISSING_WITNESS_FIELD` | `WITNESS_COUNTER_MISMATCH` → S7（§6.3 L286） | **已明确**（R1 已标可确定，此处补原文） | `SRC` |
| `witness_receipt` | 内层 Receipt 对象（12 字段） | R3.2.6 L306 payload 含"Witness Receipt 原文字节（12 字段规范化对象）"；L309"只能原样嵌入" | 承载关系；原始字节/解码对象/签名部分须区分 | 未定义 | 修改受签字段 → 内层验签失败（§6.6 步 3 防伪造论证） | 承载形式 `BLOCKED`（HOLD-1）；"原样嵌入"要求 `SRC` | 混合：`SRC`+`BLOCKED` |
| `confirmed_record_digest` | 字段 9 `commit_record_digest` | R3.2.4 §4.1.2 L159："命中某已验证 COMMIT 的 `record_digest`"；字段 9："唯一命中某已验证 COMMIT 的 `record_digest`"。R3.2.6 §6.5 L306 列为 payload 外层字段、L309 泛化镜像规则；§6.6 L318 显式清单只列两个镜像 | **引用/绑定关系**；等值关系存在**规范内部张力**（§6.5 泛化规则可能覆盖但未点名字段 9；§6.6 显式清单未列） | 未命中 → `WITNESS_DANGLING_REFERENCE`；乱序 → `WITNESS_REFERENCE_OUT_OF_ORDER`（§4.3.2） | 不一致（各自命中不同 COMMIT）时行为未定义 | **未决**：既不预设相等、也不预设无等值要求；见 §9.1 | `SRC`+`UNKNOWN` |
| `joint_decision` | 字段 10 `joint_decision_digest` | R3.2.4 §4.1.2 的 WITNESS_ACK payload **无** `joint_decision` 逻辑字段；R3.2.9 §11.2 把 `joint_decision` 列为 E3 状态字段 | **对象 vs 摘要**，分属不同层（§10） | — | — | 非 payload 逻辑字段，见 §10；内层字段 10 的摘要绑定 `SRC` | `SRC`+层次分离 |
| `commit_record_digest` / `joint_decision_digest` / `activation_*` / `config_version` | 字段 9/10/5/6/7 | R3.2.4 §4.1.2 L160 **禁止**这些作为 WITNESS_ACK payload 逻辑字段；它们是内层 Receipt 字段与 E2/E3 状态字段 | 内层/状态层字段，**非** payload 逻辑字段 | — | — | 见 §10；不是"字段冲突" | `SRC` |

### 9.1 `confirmed_record_digest` 专项（保持未决；R2.1 补充规范内部张力）
- `SRC`：外层 `confirmed_record_digest` 的约束是"命中某已验证 COMMIT 的 `record_digest`"（R3.2.4 §4.1.2 L159、§4.3.2 #7）；内层字段 9 `commit_record_digest` 约束是"唯一命中某已验证 COMMIT 的 `record_digest`"（R3.2.6 L255）。

**规范内部张力（三句话必须并列呈现，不得简化为"没有任何等值要求"）**：
1. **§6.5 L306**（`SRC`）：明确 `confirmed_record_digest` 是 payload 的一个外层字段——它具有"外层字段"身份。
2. **§6.5 L309**（`SRC`）：泛化规则"外层镜像字段必须与内层对应值逐字节相等"。该规则**可能覆盖** `confirmed_record_digest`——因 §6.5 把它与 `external_witness_id`/`witness_counter` 并列列为 payload 外层字段。但 §6.5 **没有直接点名** `confirmed_record_digest` 对应内层哪个字段（未写"等于字段 9"）。
3. **§6.6 L318**（`SRC`）：显式校验清单只列 `external_witness_id` 与 `witness_counter` 两个镜像须等于内层字段 3、8，**没有列出** `confirmed_record_digest`。

- **不得推导（双向）**：
  - "两个字段都引用某 COMMIT"仅说明各自满足引用约束，**不**说明必须逐字节相等，也**不**说明必须引用同一 COMMIT。
  - 但也不能反过来说"§6.6 未列 = 明确无等值要求"——因为 §6.5 L309 的泛化镜像规则措辞未设例外清单，其与 L318 显式清单的关系本身未澄清。R2 原文"无文本规定二者逐字段相等"忽略了 §6.5 L309 的泛化规则，本修订更正为"存在未裁决的规范张力"。
- **未决项（`TODO`——需规范维护者裁决的最小问题）**：
  - (a) R3.2.6 §6.5 L309 的"外层镜像字段须逐字节相等"泛化规则**是否适用于** `confirmed_record_digest` ↔ 内层字段 9 `commit_record_digest`？
  - (b) 若适用，§6.6 L318 显式清单为何未列该字段——是遗漏还是有意排除？
  - (c) 若要求相等，二者引用不同 COMMIT 时的失败码是什么（沿用 `WITNESS_DANGLING_REFERENCE` 还是新码）？

在 (a)–(c) 裁决前，`confirmed_record_digest` 与字段 9 的关系**保持 `BLOCKED`，不预设相等、也不预设无等值要求**。

---

## 10. R2-D — 帧字段与 E3 持久化状态字段分离（修订 R1 §4/§11）

### 10.1 五层数据层次

| 层 | 名称 | 定义 | 字段来源 |
|---|---|---|---|
| L0 | CCJ 物理帧 | **只含物理部件**：帧头（magic/version/type/长度/sequence/prev_digest）+ payload **原始字节**（opaque）+ payload_digest + record_digest + frame_signature。**不含任何逻辑字段**——payload 在此层只作为不透明字节存在 | `iam_ccj.py` 帧结构（L16–19、L92、L391）；`SRC` |
| L1 | WITNESS_ACK payload（逻辑字段） | 4 个逻辑字段：`external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`（R3.2.4 §4.1.2 L154–159）；R3.2.6 §6.5 L306 明确 payload 含 Witness Receipt 原文字节 + 三个外层字段 | R3.2.4 §4.1.2 + R3.2.6 §6.5；`SRC`；物理序列化 `BLOCKED` |
| L2 | 内层 WitnessReceipt 对象 | 12 字段（11 unsigned + 1 签名） | R3.2.9 §6.2；TLV 布局待裁决 |
| L3 | 验证后的 Witness evidence | 内层验签 + 三标识绑定 + digest/activation 绑定 + 镜像校验 + 前缀内单调裁决全部通过 | R3.2.6 §6.6 步 3–8 |
| L4 | E3 Commit/Witness 持久化状态对象 | 8 字段，**schema 计数中的 L1 状态对象**（R3.2.9 §11.2 L672） | 从已验证 COMMIT / JointDecision / Activation / 验证后 evidence 派生 |

**L0 与 L1 的区分（R2.1 修正）**："物理帧包含 payload" ≠ "字段直接属于物理帧头"。CCJ 帧头（L0）只有固定结构字段与原始 payload 字节，**不解析** `external_witness_id`/`witness_counter`/`confirmed_record_digest`；这三个字段与 `witness_receipt` 一起构成 payload 的**逻辑字段集合**（L1）。R2 曾把三者标为 L0"帧专属字段"是层次误置，本修订更正。

**关键更正**：R3.2.9 §11.2 L668–679 把 E3 列为 schema 计数的 **L1 状态对象**、WitnessReceipt 列为 **L2 对象**（此处"L1/L2"是 §11.2 的 schema 计数层级，与本表数据层次 L0–L4 是两套编号，不可混同）。R3.2.4 §4.1.2 的 4 字段是 **WITNESS_ACK payload 逻辑字段（本表 L1）**，既不是帧头字段（本表 L0），也不是 E3 schema（本表 L4）。"4 字段 vs 8 字段"是**不同抽象层的字段数**，不构成同一物理 Schema 冲突。

### 10.2 逐字段来源映射

| 字段 | L0 帧部件（物理） | L1 payload（逻辑） | L2 Receipt | L3 evidence | L4 E3 状态 | 说明 / 证据 |
|---|---|---|---|---|---|---|
| `external_witness_id` | **否**（payload 逻辑字段，非帧头字段） | 是（4 逻辑字段之一；外层镜像） | 字段 3 | 单射绑定通过 | 是 | 来自 **payload 解码** + 从 Receipt 解码 + 镜像逐字节相等（§9）。`SRC` R3.2.6 §6.5/§6.6 |
| `witness_counter` | **否**（payload 逻辑字段，非帧头字段） | 是（4 逻辑字段之一；外层镜像） | 字段 8 | 前缀内单调裁决 | 是 | 来自 **payload 解码** + 内层受签；单调只用内层值（§9）。`SRC` R3.2.6 §6.5/§6.6 |
| `witness_receipt` | 否（帧头无此项；L0 仅含其原始字节） | 是（4 逻辑字段之一；承载 Receipt 原文字节） | 整个对象 | 解码后验证 | 是 | 承载形式 `BLOCKED`；"原样嵌入" `SRC`。见 §9 |
| `confirmed_record_digest` | **否**（payload 逻辑字段，非帧头字段） | 是（4 逻辑字段之一；镜像关系未决） | 否（未决是否等于字段 9） | 引用绑定 | 是 | payload 逻辑字段 + 状态字段；与字段 9 关系 `TODO`（§9.1） |
| `commit_record_digest` | 否 | 否（不在 4 逻辑字段中） | 字段 9（raw32） | 已验签绑定 | 是（E3 状态字段） | 从 Receipt 派生 + E3 状态字段；**非帧头字段、非 payload 逻辑字段**。`SRC` R3.2.9 §11.2 L672 |
| `commit_state` | 否 | 否 | 否 | 否 | 是 | **仅 E3 状态模型**；历史规范未规定 payload 逻辑字段来源 → `UNKNOWN`/`TODO` |
| `joint_decision` | 否 | 否 | 否（只有其摘要） | 派生 | 是 | **E3 状态字段**；JointDecision 本身是 L2 独立对象（16 字段，§7.2），其摘要是 Receipt 字段 10。`SRC` R3.2.9 §11.2 |
| `durability_level` | 否 | 否 | 否 | 否 | 是 | **仅 E3 状态模型**；无 payload 逻辑字段来源 → `UNKNOWN`/`TODO` |
| `activation_id` | 否 | **禁止**（R3.2.4 §4.1.2 L160 明确禁止进入 payload） | 字段 5 | 绑定校验 | 是（E2） | 内层 Receipt 字段 + E2 状态；**不是** WITNESS_ACK payload 逻辑字段。`SRC` |
| `activation_sequence` | 否 | 禁止（同上） | 字段 6 | 绑定校验 | 是（E2） | 同上 |
| `config_version` | 否 | 禁止（同上） | 字段 7 | 绑定校验 | 是（E2） | 同上 |

**结论（R2.1 修正）**：WITNESS_ACK 的 4 个 payload 逻辑字段（L1）是 `external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`（R3.2.4 §4.1.2 + R3.2.6 §6.5）；**它们都不是 CCJ 帧头字段（L0）**——帧头只承载不透明 payload 字节。E3 中的 `commit_state`、`durability_level`、`joint_decision`（对象）在历史规范中**没有 payload 逻辑字段来源**，标 `UNKNOWN`/`TODO`；不得把它们写入 payload schema。`activation_*`/`config_version` 被 R3.2.4 §4.1.2 明确禁止进入 payload，但仍合法存在于内层 Receipt（字段 5/6/7）与 E2 状态——这是层次差异，不是协议冲突。

---

## 11. HOLD-1 — Payload 物理序列化：`BLOCKED`（保留 R1 结论）

### 11.1 仍然缺失的唯一决策
1. **容器编码**：UTF-8 JSON / 二进制 TLV 直拼——历史"规范化对象"（JSON 语义）与"原文字节"（二进制语义）措辞矛盾（R3.2.5 L272、R3.2.6 L306）。
2. **物理序列化方式（R2.1 修正表述）**：**"逻辑字段集合"与"物理序列化方式"必须分开**——
   - **已知（有历史依据，不是 HOLD）**：WITNESS_ACK payload 的 **4 个逻辑字段** = `external_witness_id`、`witness_counter`、`witness_receipt`、`confirmed_record_digest`（R3.2.4 §4.1.2 L154–159 的 4 个必需字段；R3.2.6 §6.5 L306 进一步明确 payload 含 Receipt 原文字节 + 三个外层字段）。该集合有明确 `SRC` 依据，**不因 HOLD-1 而未冻结**。
   - **未知（HOLD-1 的真正阻塞点）**：这 4 个逻辑字段与 Receipt 原文字节**如何物理序列化**——容器、字段名、承载形式、长度前缀、Base64、canonicalization、错误处理（见本条 1/3/4/5/6/7/8 项）。
   - R2 原文"payload 承载集合未冻结"过宽，已修正为"逻辑字段集合已知、物理序列化未冻结"。E3 的 8 个状态字段（§10）属不同层，不属于 payload 逻辑字段集合。
3. **Receipt 字段名 / 承载形式**：嵌套对象 / Base64 字符串 / raw bytes 长度前缀——无裁决。
4. **Base64 变体与 padding**：`canonical.py` L43–50 提供标准 Base64 原语，但**未绑定**到 WITNESS_ACK payload（`SRC`）。
5. **Receipt 原始字节最大长度口径**：R3.2.4 §4.1.2 L158 `≤ 4096 字节`，但计算口径（是否含前缀/外层签名）未定。
6. **JSON 重复键 / 缺失 / 额外 / 类型错误**：物理层错误裁决未冻结。
7. **canonicalization 边界**：`canonical_json_bytes()`（`canonical.py` L13–23：`sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False`）适用于 Trust Root/DAG 对象；CCJ `payload_digest = SHA256(DOMAIN_PAYLOAD||payload)` 作用于原始 payload 字节。二者是否同时作用于 WITNESS_ACK payload、以谁为准，未定。**不得因该函数存在就认定 payload 必须 canonical JSON。**
8. **外层 payload digest 与 Receipt 内层签名的关系**：未定。

### 11.2 裁决
`BLOCKED`。不再声称存在"完整合法 WITNESS_ACK payload 示例"；任务要求的该示例按关键停止规则标记 `BLOCKED`（§8.8）。

---

## 12. HOLD-2 — TLV 长度前缀：`BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`

R2-A（§5）表明：uint16 与 uint32 是否描述同一字节位置无法由原文唯一确定；四种候选字节互斥（§8.7）。**R2 不选择任何一种**。

**最小裁决问题（供规范维护者）**：
1. R3.2.6 §6.2 字段表的 `opaque UTF-8，长度前缀 uint16 BE` 是 (a) TLV 外层长度、(b) 字符串 value 内部长度，还是 (c) 不应进入字节流的历史描述错误？
2. canonical 规则 `length(uint32 BE, 4 字节)` 与字段表 uint16 是否落在同一字节位置？
3. 字符串字段的 `value` 究竟是裸 UTF-8 字节（R3.2.6 L263 字面）还是 `uint16be(len)||UTF8`？
4. 上述裁决是否适用于撤销对象 / JointDecision / Trust Root Update（全协议族一致性如何保持）？
5. 是否存在依赖某种读法的已部署接收方（`UNKNOWN`：未做部署面审计）？

---

## 13. HOLD-3 — 外层镜像与状态绑定：部分恢复，部分保留

- **已恢复（`SRC`）**：`external_witness_id`↔字段 3、`witness_counter`↔字段 8 的逐字节镜像（§9）。
- **保留未决（`TODO`）**：`confirmed_record_digest` 与字段 9 的关系（§9.1，规范内部张力：§6.5 泛化镜像规则 vs §6.6 显式清单未列）；`witness_receipt` 承载形式（HOLD-1）；E3 字段来源（§10）。
- **层次更正**：R3.2.4 的 payload 逻辑字段（L1，非帧头字段 L0）与 R3.2.9 E3 状态字段分属不同层（§10），不再判为"Schema 冲突"。

---

## 14. 验证职责与顺序（`SRC` R3.2.9 §6.6；本阶段只冻结职责，不实现）

1. **CCJ Parser**：只做物理帧结构、raw payload、摘要链；不解析 Receipt（`SRC iam_ccj.py`）。
2. **Writer 外层验签**：只验 Writer 对完整帧体签名（`DOMAIN_SIGNATURE || frame_body_without_signature`）；不解析 payload（`SRC iam_ccj_writer_signature.py`）。
3. **Payload Decoder**：严格解码 WITNESS_ACK payload — `TODO`（HOLD-1 阻塞）。
4. **Receipt Decoder**：严格解码 12 字段 Receipt — `TODO`（HOLD-2 阻塞）。
5. **Witness Identity Resolver**：从经认证的 Trust Root **快照**解析身份与公钥（§14.1）。
6. **Witness Signature Verifier**：验 `DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes`。
7. **Evidence Binder**：绑定已验证 COMMIT、JD、activation。
8. **Prefix Monotonicity Checker**：前缀内 per-witness 计数裁决（R3.2.9 §6.3/§6.8，**不得**声称整机防回滚）。

**边界声明**：外层 Writer 签名有效 **不代表** 内层 Witness Receipt 有效（`SRC` R3.2.9 §6.5）。

### 14.1 Trust Root 快照纪律
Bootstrap 验证、Trust Root 组合验证、身份映射、公钥读取必须针对**同一规范化快照**；禁止验签后回读原始 Trust Root；遵循 MVP-02-04-01-R2.1 严格结构规范化（精确 dict/list 类型、精确 `str` 键、拒绝循环引用、不调用用户 `__deepcopy__`/`__copy__`）。`SRC`：`iam_ccj_writer_signature.py` R2.1 实现。

---

## 15. 错误处理矩阵（`SRC` R3.2.4 §4.3.2、R3.2.6 §6.2/§6.3/§6.5；`ARCH` 推导）

| 错误 | 裁决 | 层级 |
|---|---|---|
| Receipt 字段缺失/空/零长度 | `WITNESS_RECEIPT_FIELD_INVALID` fail closed | 内层（语义 `SRC`，物理解码 `TODO`） |
| 未知 tag / 乱序 / 重复 / 尾随字节 | fail closed（`ARCH`） | 内层 |
| 字符串含 NUL / 超 128 字节 | fail closed | 内层 |
| `witness_decision` 非 1/2 | fail closed | 内层 |
| `confirmed_record_digest` 未命中已验证 COMMIT | `WITNESS_DANGLING_REFERENCE` / `WITNESS_REFERENCE_OUT_OF_ORDER` | 外层 |
| 外层 `witness_counter` ≠ 内层字段 8 | `WITNESS_COUNTER_MISMATCH` → S7 | 外层 |
| 外层 `external_witness_id` 解析失败 | `WITNESS_IDENTITY_MISMATCH` → S7 | 外层 |
| JSON 重复键 / 非法 UTF-8 / 非法 Base64 | 未定义 | 物理层 `BLOCKED` |
| 外层字段缺失/冲突/类型错误 | 未定义 | 物理层 `BLOCKED` |

---

## 16. 兼容性说明
- 四种长度候选在 `src/**`/`tests/**` 均**无**对应编码器或字节 fixture（`ARCH` 核查）：唯一 struct 是 CCJ 帧头的 `>4sHBHIQ32sI`（`iam_ccj.py` L92），属帧层，非 Receipt 层。
- 未发现 uint16 读法的已部署兼容性负担（`UNKNOWN`：未做部署面审计）。
- `canonical.py` 的标准 Base64 原语存在但未绑定 payload；不能据此推断 Base64 为已冻结承载形式。
- 本阶段无代码变更，`src/**`、`tests/**` 与 BASE 一致。

---

## 17. 证据分级汇总

| 项 | 分级 |
|---|---|
| Git 门禁、BASE/parent/remote SHA、worktree 状态 | `SRC` |
| 12 字段语义与取值约束 | `SRC` |
| `DOMAIN_WITNESS_RECEIPT` 文本与 hex | `SRC` + 复算一致 |
| 字段 12 排除规则 | `SRC` |
| 两个镜像关系（§9） | `SRC` |
| 五层数据分离（§10） | `SRC` + `ARCH` |
| 长度层次分析（§5） | `SRC` + `ARCH`；结论 `UNKNOWN`/`TODO` |
| 字节示例 §8（四种候选） | `ARCH`（本文内联复算，非 `TEST-RUN`） |
| 验证职责与顺序 | `SRC` + `ARCH` |
| HOLD-1 / HOLD-2 / HOLD-3 未决项 | `BLOCKED` / `UNKNOWN` / `TODO` |
| Payload Decoder / Receipt Decoder 实现 | `TODO` |

---

## 18. 三个 HOLD 最新状态

| HOLD | R1 状态 | R2 状态 | 依据 |
|---|---|---|---|
| HOLD-1 Payload 物理编码 | BLOCKED | **BLOCKED（不变）** | §11：8 项唯一决策缺失；不得因 canonical_json_bytes 存在而冻结 |
| HOLD-2 TLV 长度前缀 | 有倾向性裁决（u32be）待确认 | **`BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`**（撤回倾向性裁决） | §5/§12：层次归属未定，四种候选字节互斥，5 个最小裁决问题 |
| HOLD-3 外层镜像与状态绑定 | BLOCKED（全标） | **部分已恢复 / 部分保留** | §9/§13：两个镜像 `SRC` 恢复；confirmed_record_digest 与 E3 来源保留 `TODO`；层次分离 |

---

## 19. UNKNOWN / TODO

**UNKNOWN：**
- 字段表 uint16 的层次归属（TLV 外层 / 字符串内部 / 描述错误）——§5.6。
- 是否存在依赖某长度候选的已部署接收方（未做部署面审计）。
- `commit_state`、`durability_level`、`joint_decision`（对象）的物理帧来源——§10.2。
- WITNESS_ACK payload 是否有本语料外的物理编码补充定义。

**TODO（待规范维护者裁决的唯一决策）：**
1. HOLD-2 的 5 个最小裁决问题（§12）。
2. HOLD-1 的 8 项 payload 物理编码决策（§11.1）。
3. HOLD-3：`confirmed_record_digest` 与字段 9 关系（§9.1）、E3 字段来源（§10.2）。
4. 裁决完成后，方可考虑 MVP-02-05-01；本阶段严禁进入。

---

## 20. FINAL STATUS

`BLOCKED`

（本文件为证据审查报告，不是冻结协议规范；HOLD-1 保持 BLOCKED，HOLD-2 由"倾向性裁决"回退为 `BLOCKED — SPECIFICATION OWNER DECISION REQUIRED`，HOLD-3 恢复两项明确镜像、其余保留未决；未进入 MVP-02-05-01。）
