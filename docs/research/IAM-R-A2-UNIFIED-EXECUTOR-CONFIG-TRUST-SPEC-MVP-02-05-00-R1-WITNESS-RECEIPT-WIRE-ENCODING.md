# IAM-R-A2 Unified Executor Config Trust — MVP-02-05-00-R1

# Witness Receipt Wire Encoding Addendum — BLOCKED 证据裁决报告

> **状态：`BLOCKED`** — 本文件不是冻结规范。三个 HOLD 中 HOLD-1、HOLD-3 无法从固定基线语料中获得唯一裁决；按任务 §11 关键停止规则，不得以合理推测填补协议空白。本文只提供证据、差异表、可复算字节与待裁决问题，交独立审查与用户裁决。
>
> 本阶段**未实现任何代码**、**未修改任何既有文件**、**未运行项目测试**、**未进入 MVP-02-05-01**。

---

## 1. 适用范围与非目标

### 1.1 适用范围
- 在 R-A2 冻结规范基础上，核对 Witness Receipt 的**历史物理编码定义链**，针对 MVP-02-05-00 审计确认的三个 HOLD 做证据裁决。
- 产出：历史差异表、可确定项的字节级复算、不可确定项的精确"缺失决策"清单。

### 1.2 非目标
- 不重新设计 Witness Receipt，不改变其安全语义，不扩展 Evidence Qualification。
- 不进入 MVP-02-05-01（Receipt Decoder 实现）。
- 不修改 R3.2.6–R3.2.10 主规范、MVP-02-00 至 MVP-02-04-01 补充件、`src/**`、`tests/**`、README 或项目配置。
- 不把设计倾向写成"已冻结"，不把源码事实写成"已实现"，不把复算写成"测试已运行"。

### 1.3 为什么是 BLOCKED 而不是 READY
任务 §11 关键停止规则：**若历史规范与当前冻结规范无法支持某项唯一裁决，必须停止并报告 `BLOCKED`，不得以合理推测填补协议空白。** 经逐项核对：
- **HOLD-1（Payload 物理编码）**：`BLOCKED` — 物理容器、字段集合、Receipt 承载形式、Base64 变体、重复键/顺序/错误处理全部无冻结依据。
- **HOLD-2（TLV 长度前缀 uint16/uint32）**：存在**明显文本权威层级**（u32be 进入签名公式、uint16 仅在描述列），可给出倾向性裁决，但按整体验收规则**不在本文单方面冻结**；见 §5。
- **HOLD-3（外层镜像映射）**：`BLOCKED` — `confirmed_record_digest` 与内层字段 9 的关系无依据；外层字段集合本身在 R3.2.4 §4.1.2 与 R3.2.9 §11.2 之间不一致。

---

## 2. 固定基线与 Git 门禁

| 项 | 值 | 核验结果 |
|---|---|---|
| 任务固定 BASE | `f2c7dc894f60b9599f967a30127828ee4db648d7` | `SRC` `cat-file -t` = commit |
| BASE parent | `b26e3829d6e12cc62311ef66db54c63dc6ae215c` | `SRC` `rev-parse BASE^1` 一致 |
| BASE 名称 | MVP-02-04-01-R2.1 — APPROVED / FROZEN | — |
| 本地权威 worktree | `D:/Research/online-agent-budget-lab-iam-mvp-02-04-r2-1` HEAD = BASE | `SRC` 一致、clean |
| 发布仓主 worktree HEAD | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` | 长期基线；非本阶段工作树，按项目 worktree 隔离惯例不视为门禁失败 |
| `ls-remote` R2.1 分支 SHA | `f2c7dc894f60b9599f967a30127828ee4db648d7` | `SRC` 与 BASE 一致 |
| R2.1 worktree / 发布仓 status | clean | `SRC` 无输出 |
| 目标分支（本地+远端） | 不存在 | `SRC` 核验通过 |
| 新建 worktree | `D:/Research/online-agent-budget-lab-iam-mvp-02-05-00-r1` | `SRC` HEAD = BASE、分支 `iam-mvp-02-05-00-r1-wire-encoding-addendum` |
| 活动 worktree 冲突 | 无同名分支/路径 | `SRC` 核验通过 |

证据分级：`SRC` = 直接读取自 Git 对象/文件；`ARCH` = 规范文本推导；`TEST` = 已存在测试设计；`TEST-RUN` = 实际运行测试（本阶段无）；`UNKNOWN` = 未知；`TODO` = 待实现/待裁决。

---

## 3. 历史定义与权威性核对（逐项差异表）

核对来源：`R3.2.4 §4.1.2/§4.3.2`、`R3.2.5 §6.2`、`R3.2.6 §6.2`、`R3.2.7`、`R3.2.8`、`R3.2.9 §6.2/§6.5/§10.1/§11.2`、`R3.2.10`；`canonical.py`；`iam_ccj.py`；`iam_ccj_writer_signature.py`。`SRC`（均为只读读取）。

| # | 定义项 | 历史版本定义 | R3.2.9 定义 | 当前源码/测试 | 裁决 |
|---|---|---|---|---|---|
| 1 | 字符串字段长度前缀（编码列） | R3.2.5/6/7/8 字段表：`opaque UTF-8，长度前缀 uint16 BE`，1–128 字节 | §6.2 未列字段表，仅保留公式 | 无 Receipt 编解码实现 | 见 #2，冲突未消解 |
| 2 | TLV 长度前缀（签名公式） | R3.2.5 `len(uint32 BE,4)`；R3.2.6/7/8 `tag(u8,i)||len(u32be)||value` | §6.2 L230：`witness_unsigned_bytes = concat(tag(u8,i)||len(u32be)||value(field_i) for i=1..11)` | 无实现 | **同一长度字段**：#1 与 #2 冲突；#2 有更强文本权威（见 §5） |
| 3 | Receipt 原文字节承载形式 | R3.2.5：`原文字节（长度前缀 + 10 字段规范化对象）`；R3.2.6/7/8：`原文字节（12 字段规范化对象）` | §6.2 仅 12 字段语义；§11.2 列 `witness_receipt` 为 E3 字段 | `iam_ccj.py` 只保留 raw payload bytes；无 encoder/decoder | `BLOCKED`：JSON/二进制、嵌套对象/Base64/raw 未定 |
| 4 | WITNESS_ACK payload 物理容器 | R3.2.4 §4.1.2 逻辑字段表（4 必需字段），无物理序列化 | §11.2 E3 列为 8 字段 | Parser 不解析 payload；Writer 验签只验帧体 | `BLOCKED`：UTF-8 JSON vs 二进制 TLV 未定 |
| 5 | 外层字段集合 | R3.2.4 §4.1.2：`external_witness_id`/`witness_counter`/`witness_receipt`/`confirmed_record_digest`（并禁止配置字段） | §11.2 E3 8 字段：+`commit_record_digest`/`commit_state`/`joint_decision`/`durability_level` | 无 | `BLOCKED`：4 字段 vs 8 字段不一致 |
| 6 | `confirmed_record_digest` 语义 | R3.2.4 §4.1.2：命中某已验证 COMMIT `record_digest`；§4.3.2#7 同 | §6.5：外层镜像须与内层逐字节相等（泛指） | 无 | `BLOCKED`：从未指明等于内层字段 9 |
| 7 | 内层字段 9 `commit_record_digest` | R3.2.5/6：唯一命中某已验证 COMMIT 的 `record_digest` | §6.2 保留 | 无 | 与 #6 关系未定 |
| 8 | 字段缺失/额外/重复/非规范编码失败行为 | R3.2.5 §6.2#3：`WITNESS_RECEIPT_FIELD_INVALID`；编码纪律：未知字段 fail closed | §6.2 继承 | 无 | 部分可确定（见 §9 错误处理矩阵），物理层仍 BLOCKED |
| 9 | `DOMAIN_WITNESS_RECEIPT` | R3.2.4 §10：`IAM2-WITNESS-RECEIPT-v1\0`，24 字节 | R3.2.9 §10.1 L639：同，精确 hex 已列 | 源码无此常量 | 值可确定；源码装配 `TODO` |
| 10 | 外层 Writer 验签 | R3.2.5 §6.3：`DOMAIN_SIGNATURE || frame_body_without_signature` | §6.5 保留 | `iam_ccj_writer_signature.py`：只验帧体、不解析 payload | 可确定（`SRC`+`ARCH`） |

---

## 4. HOLD-1 — Payload 物理序列化：`BLOCKED`

### 4.1 缺失的唯一决策（不得由实现者自行选择）
以下每一项在冻结语料中均无唯一答案；若任意一项由实现者猜测，不同实现者会写出不同字节，违反任务 §9.11 的可复算要求：

1. **容器编码**：WITNESS_ACK payload 是否 UTF-8 JSON？还是二进制 TLV 直拼？历史出现"规范化对象"（含 JSON 语义）与"原文字节"（含二进制语义）两种措辞，互相矛盾。
2. **JSON 顶层字段精确集合**：R3.2.4 §4.1.2 为 4 字段，R3.2.9 §11.2 E3 为 8 字段；且 R3.2.4 §4.1.2 明确**禁止** `activation_id`/`activation_sequence`/`config_version`/配置摘要进入 WITNESS_ACK，而任务 §7 要求映射这些字段——规范与任务清单不一致。
3. **Receipt 字段名**：`witness_receipt` 的 JSON key 名未冻结。
4. **Receipt 承载形式**：嵌套 JSON 对象 / Base64 字符串 / raw bytes 长度前缀——三种可能并存，无裁决。
5. **Base64 变体与 padding**：若采用 Base64，标准/URL-safe、是否 padding、解码后是否重编码一致，未定。冻结源码 `canonical.py:43-50` 提供 `b64encode`/`b64decode(validate=True)` 标准 Base64 原语，但**未将其绑定到 WITNESS_ACK payload**。
6. **Receipt 原始字节最大长度口径**：R3.2.4 §4.1.2 写 `≤ 4096 字节`，但"计算口径"（是否含长度前缀、是否含外层签名）未定。
7. **重复键**：JSON 重复键行为未冻结（`allocation_snapshot.py:179 strict_json_loads` 存在于设计审计 R1 记载，但未绑定到 CCJ payload）。
8. **字段缺失/额外/错误类型**：物理层错误裁决未冻结。
9. **字段顺序对 payload digest 的影响**：`canonical_json_bytes()`（`canonical.py:13-23`，`sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False`）适用于 Trust Root/DAG 类对象；CCJ 帧 `payload_digest = SHA256(DOMAIN_PAYLOAD||payload)`（`iam_ccj.py:96`）作用于原始 payload 字节。二者是否对 WITNESS_ACK payload 同时生效、以谁为准，未定。
10. **Receipt 内层字段顺序对内层签名的影响**：由 §6.2 公式确定为 1→11 固定顺序（唯一可确定项，见 §5/§6）。

### 4.2 裁决
`BLOCKED`。无法在不引入未经授权协议决定的前提下生成"完整合法 WITNESS_ACK payload 示例"或"canonical payload schema"。任务 §9 要求此类情形明确标记 BLOCKED，不得编造。

---

## 5. HOLD-2 — TLV 长度前缀：`uint16` vs `uint32`

### 5.1 两种写法的准确出处（`SRC`）
- **uint16 BE**：仅出现在字段表"编码"列。R3.2.5 L251–253、R3.2.6 L248–251、R3.2.7 L252–255、R3.2.8 L258–261。描述：`witness_id`/`external_witness_id`/`witness_key_id`/`activation_id` 为 `opaque UTF-8，长度前缀 uint16 BE`。**从未进入任何公式、编码器、测试或源码**。
- **uint32 BE**：出现在紧随字段表的"canonical 编码规则（精确）"。R3.2.5 L263、R3.2.6 L262、R3.2.7 L266、R3.2.8 L272：`tag(uint8, i) || length(uint32 BE, 4 字节) || value`。签名公式 R3.2.5 L266、R3.2.6 L265、R3.2.7 L269、R3.2.8 L275、R3.2.9 L230 一律 `len(u32be)`。**全协议族一致**（JD §7.3、撤销 §8.9.2、Trust Root §11.5.1 均 `len(u32be)`）。

### 5.2 是否描述同一编码层次
是。字段表"编码"列描述的正是该字段 value 之前的**同一个长度前缀**；"canonical（精确）"规则描述的也是该长度前缀。二者宽度互斥（2 字节 vs 4 字节），不存在"两层长度前缀"的第三解释空间。反例见 §8.4。

### 5.3 文本权威层级（倾向性裁决，非单方面冻结）
- 决定实际签名字节的是 `witness_unsigned_bytes`，而它由带 `len(u32be)` 的公式定义；`uint16` 写法不进入签名输入。
- 带 `u32be` 的规则被显式标注"**精确**"，且跨 5 个规范版本稳定、跨所有对象类型一致。
- 冻结源码中无任何 uint16 TLV 实现（`src/**` 无 Receipt 编解码），亦无 Base64/uint16 的已发布兼容性负担（`UNKNOWN`：未做全仓部署面审计）。
- **倾向性裁决**：`u32be`（4 字节大端）是签名字节的权威长度前缀；字段表 `uint16 BE` 为陈旧描述标签，应废止。
- **但**：按任务 §11 整体规则（HOLD-1/HOLD-3 已 BLOCKED）与用户"不得为了让 HOLD 变绿而自行裁决"的要求，本文**不将其写成已冻结规范**，留待独立审查确认。

### 5.4 规范性措辞（建议，待裁决后生效）
> Witness Receipt 的 11 个 unsigned 字段一律按 `tag(u8,i) || len(u32be,4) || value` 编码；`witness_receipt_version` 等非字符串字段的 `len` 固定为其 value 字节数。字段表"长度前缀 uint16 BE"表述作废。

---

## 6. 12 字段 TLV 编码表（字段语义可确定；宽度裁决见 §5）

| # | 字段 | 类别 | 编码 | 冻结状态 |
|---|---|---|---|---|
| 1 | `witness_receipt_version` | unsigned | uint8 = `1` | `SRC` R3.2.6 L247 |
| 2 | `witness_id` | unsigned | UTF-8，1–128 字节，无 NUL | `SRC`；长度前缀宽度见 §5 |
| 3 | `external_witness_id` | unsigned | UTF-8，1–128 字节，无 NUL | `SRC`；同上 |
| 4 | `witness_key_id` | unsigned | UTF-8，1–128 字节，无 NUL | `SRC`；同上 |
| 5 | `activation_id` | unsigned | UTF-8，1–128 字节，无 NUL | `SRC`；同上 |
| 6 | `activation_sequence` | unsigned | uint64 BE | `SRC` R3.2.6 L252 |
| 7 | `config_version` | unsigned | uint64 BE | `SRC` R3.2.6 L253 |
| 8 | `witness_counter` | unsigned | uint64 BE，**受内层签名保护** | `SRC` R3.2.6 L254 |
| 9 | `commit_record_digest` | unsigned | raw 32 字节 | `SRC` R3.2.6 L255 |
| 10 | `joint_decision_digest` | unsigned | raw 32 字节 | `SRC` R3.2.6 L256 |
| 11 | `witness_decision` | unsigned | uint8 enum：`1=WITNESS_CONFIRMED`、`2=WITNESS_DISPUTED` | `SRC` R3.2.6 L257 |
| 12 | `witness_signature` | 签名 | Ed25519 raw 64 字节，**不进入 unsigned bytes** | `SRC` R3.2.6 L258/L265 |

字段顺序固定 1→11，禁止跳过/重排/缺失/重复/乱序/未知 tag/尾随字节（`ARCH` 由 R3.2.6 §6.2 编码纪律与 §6.5 fail-closed 推导；物理层解码实现 `TODO`）。

---

## 7. 完整签名输入公式（字段语义层可确定；宽度裁决见 §5）

```
witness_unsigned_bytes = concat(tag(u8,i) || len(u32be) || value(field_i) for i = 1..11)
witness_signature_input = DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes
witness_signature       = Ed25519(witness_sk, witness_signature_input)   # 12 字段，raw 64 字节
```
`SRC`：R3.2.9 §6.2 L230、§10.1 L639；R3.2.6 §6.2 L265。字段 12 完全排除在 `witness_unsigned_bytes` 之外——它是被验证对象，不是被签对象。

---

## 8. 可复算字节示例（本文内联复算，非项目测试）

> 标注：以下字节由本文按 §6/§7 规则**内联计算**得到（计算方法：`python3` 标准库 `struct.pack`/`bytes.hex`），属于 `ARCH` 复算证据，**不是** `TEST-RUN`，不对应任何已存在 fixture。

### 8.1 `DOMAIN_WITNESS_RECEIPT`（`SRC` + 复算一致）
- 文本：`IAM2-WITNESS-RECEIPT-v1\0`，长度 24 字节。
- hex：`49 41 4d 32 2d 57 49 54 4e 45 53 53 2d 52 45 43 45 49 50 54 2d 76 31 00`
- 与 R3.2.9 §10.1 L639 所列 hex 逐字节一致。

### 8.2 完整合法 Receipt 字段取值示例（语义层；物理承载形式未定）
| # | 字段 | value | 字节数 |
|---|---|---|---|
| 1 | version | `01` | 1 |
| 2 | witness_id | `77 2d 31`（"w-1"） | 3 |
| 3 | external_witness_id | `65 78 74 2d 77 2d 31`（"ext-w-1"） | 7 |
| 4 | witness_key_id | `77 6b 2d 31`（"wk-1"） | 4 |
| 5 | activation_id | `61 63 74 2d 31`（"act-1"） | 5 |
| 6 | activation_sequence | `00..01`（uint64 BE = 1） | 8 |
| 7 | config_version | `00..02`（uint64 BE = 2） | 8 |
| 8 | witness_counter | `00..01`（uint64 BE = 1） | 8 |
| 9 | commit_record_digest | `00 01 .. 1f` | 32 |
| 10 | joint_decision_digest | `20 21 .. 3f` | 32 |
| 11 | witness_decision | `01`（CONFIRMED） | 1 |
| 12 | witness_signature | 未给出（签名输入依赖私钥） | 64 |

### 8.3 12 字段 `witness_unsigned_bytes`（逐字段 TLV，u32be 读法）
```
01 00 00 00 01 01
02 00 00 00 03 77 2d 31
03 00 00 00 07 65 78 74 2d 77 2d 31
04 00 00 00 04 77 6b 2d 31
05 00 00 00 05 61 63 74 2d 31
06 00 00 00 08 00 00 00 00 00 00 00 01
07 00 00 00 08 00 00 00 00 00 00 00 02
08 00 00 00 08 00 00 00 00 00 00 00 01
09 00 00 00 20 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
                 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
0a 00 00 00 20 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f
                 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f
0b 00 00 00 01 01
```
- `witness_unsigned_bytes` 总长 = **164 字节**。
- `witness_signature_input` = DOMAIN(24) || unsigned(164) = **188 字节**。
- 字段 12（64 字节签名）不在上述 164 字节内。

### 8.4 字符串长度边界示例与长度前缀冲突反例
- 边界：`witness_id` = `"w-1"` → UTF-8 3 字节。R3.2.6 约束 1–128 字节；128 字节合法、129 字节违规；空字符串违规（编码纪律 #3）。
- 冲突反例（同一字段 `tag=02`, value=`77 2d 31`）：
  - uint16 读法：`02 00 03 77 2d 31`（5 字节）
  - uint32 读法：`02 00 00 00 03 77 2d 31`（7 字节）
  - 两者长度不同、后续字节错位，签名输入不同 → Ed25519 结果不同。**这是必须裁决 HOLD-2 的直接原因。**

### 8.5 外层镜像不一致反例（概念，非物理字节）
- 内层字段 8 `witness_counter = 1`；若外层 `witness_counter = 2` → `WITNESS_COUNTER_MISMATCH` → S7（`SRC` R3.2.9 §6.3）。
- `confirmed_record_digest` ≠ 内层字段 9 时应如何处理：**未定义**（HOLD-3，`BLOCKED`）。

### 8.6 完整 WITNESS_ACK payload 示例
`BLOCKED` — 见 §4.2，无法在不发明协议的前提下构造。

---

## 9. 错误处理矩阵（`SRC` R3.2.4 §4.3.2、R3.2.6 §6.2/§6.5；`ARCH` 推导）

| 错误 | 裁决 | 层级 |
|---|---|---|
| Receipt 字段缺失/空/零长度 | `WITNESS_RECEIPT_FIELD_INVALID` fail closed | 内层（语义可确定，物理解码 `TODO`） |
| 未知 tag / 乱序 / 重复 / 尾随字节 | fail closed（`ARCH`，R3.2.6 编码纪律 + §6.5） | 内层 |
| 字符串含 NUL / 超 128 字节 | fail closed | 内层 |
| `witness_decision` 非 1/2 | fail closed | 内层 |
| `confirmed_record_digest` 未命中已验证 COMMIT | `WITNESS_DANGLING_REFERENCE` / `WITNESS_REFERENCE_OUT_OF_ORDER` | 外层 |
| 外层 `witness_counter` ≠ 内层字段 8 | `WITNESS_COUNTER_MISMATCH` → S7 | 外层 |
| JSON 重复键 / 非法 UTF-8 / 非法 Base64 | **未定义** | 物理层 `BLOCKED` |
| 外层字段缺失/冲突/类型错误 | **未定义**（字段集合本身不一致） | 物理层 `BLOCKED` |

---

## 10. 验证职责与顺序（`SRC` R3.2.9 §6.6；任务 §8；本阶段只冻结职责，不实现）

1. **CCJ Parser**：只做物理帧结构、raw payload、摘要链；不解析 Receipt（`SRC iam_ccj.py`）。
2. **Writer 外层验签**：只验 Writer 对完整帧体签名（`DOMAIN_SIGNATURE || frame_body_without_signature`）；不解析 payload（`SRC iam_ccj_writer_signature.py`）。
3. **Payload Decoder**：严格解码 WITNESS_ACK payload — `TODO`（HOLD-1 阻塞）。
4. **Receipt Decoder**：严格解码 12 字段 Receipt — `TODO`（HOLD-2/物理层阻塞）。
5. **Witness Identity Resolver**：从经认证的 Trust Root **快照**解析身份与公钥（快照纪律见 §10.1）。
6. **Witness Signature Verifier**：验 `DOMAIN_WITNESS_RECEIPT || witness_unsigned_bytes`。
7. **Evidence Binder**：绑定已验证 COMMIT、JD、activation。
8. **Prefix Monotonicity Checker**：per-witness 前缀内计数裁决（R3.2.9 §6.3/§6.8，仅前缀内，**不得**声称整机防回滚）。

**边界声明**：外层 Writer 签名有效 **不代表** 内层 Witness Receipt 有效（`SRC` R3.2.9 §6.5）。

### 10.1 Trust Root 快照纪律
Bootstrap 验证、Trust Root 组合验证、身份映射、公钥读取必须针对**同一规范化快照**；禁止验签后回读原始 Trust Root；遵循 MVP-02-04-01-R2.1 的严格结构规范化（精确 dict/list 类型、精确 `str` 键、拒绝循环引用、不调用用户 `__deepcopy__`/`__copy__`）。`SRC`：`iam_ccj_writer_signature.py` R2.1 实现。

---

## 11. 外层镜像映射表（HOLD-3 — `BLOCKED`）

| 外层字段 | 内层字段 | 关系 | 失败条件 | 裁决 |
|---|---|---|---|---|
| `external_witness_id` | 字段 3 | 任务要求逐字节镜像 | 未定义 | `BLOCKED`（R3.2.4 §4.1.2 仅写"匹配 trust_root.witness_identity"，未写与字段 3 逐字节相等） |
| `witness_counter` | 字段 8 | 派生镜像，逐字节相等 | `WITNESS_COUNTER_MISMATCH` → S7 | 可确定（`SRC` R3.2.9 §6.3） |
| `witness_receipt` | Receipt 12 字段 | 承载/绑定 | 未定义 | `BLOCKED`（承载形式未定，§4） |
| `confirmed_record_digest` | 字段 9 `commit_record_digest` | 任务要求裁决是否相等 | 未定义 | **`BLOCKED`**（无任何历史文本指明二者相等） |
| `joint_decision` | 字段 10 `joint_decision_digest` | 摘要 vs 对象 | 未定义 | `BLOCKED` |
| `commit_record_digest` | 字段 9 | 未定义 | 未定义 | `BLOCKED` |
| `joint_decision_digest` | 字段 10 | 未定义 | 未定义 | `BLOCKED` |
| `activation_id` | 字段 5 | R3.2.4 §4.1.2 **禁止**进入 WITNESS_ACK | 未定义 | 冲突（任务要求 vs 规范禁止） |
| `activation_sequence` | 字段 6 | 同上，禁止 | 未定义 | 冲突 |
| `config_version` | 字段 7 | 同上，禁止 | 未定义 | 冲突 |

**`confirmed_record_digest` 专项**：R3.2.4 §4.1.2 与 §4.3.2#7 只要求"命中某已验证 COMMIT 的 `record_digest`"，字段 9 要求"唯一命中某已验证 COMMIT 的 `record_digest`"。二者措辞相似，但**从未有文本声明二者是同一值或须逐字节相等**。若强行断言相等，属于发明安全语义。按任务额外要求，此处必须 `BLOCKED`。

---

## 12. 兼容性说明
- `uint16` 写法仅存于描述列，无编码器/测试/源码实例；若最终裁决 u32be，**未发现已发布兼容性负担**（`UNKNOWN`：未做全仓部署面审计）。
- 冻结源码 `canonical.py` 的标准 Base64 原语已存在，但**未绑定**到 WITNESS_ACK payload；不能据此推断 Base64 为已冻结承载形式。
- 本阶段无代码变更，`src/**`、`tests/**` 与 BASE 一致。

---

## 13. 证据分级汇总

| 项 | 分级 |
|---|---|
| Git 门禁、BASE/parent/remote SHA | `SRC` |
| 12 字段语义与取值约束 | `SRC` |
| `DOMAIN_WITNESS_RECEIPT` 文本与 hex | `SRC` + 复算一致 |
| 签名字段公式（u32be） | `SRC` + `ARCH` |
| 字节示例 §8.2/8.3/8.4 | `ARCH`（本文内联复算，非 `TEST-RUN`） |
| 验证职责与顺序 | `SRC` + `ARCH` |
| HOLD-2 倾向性裁决 | `ARCH`（待裁决，不单方面冻结） |
| HOLD-1 / HOLD-3 | `BLOCKED` / `UNKNOWN`（缺唯一决策） |
| Payload Decoder / Receipt Decoder 实现 | `TODO` |

---

## 14. 三个 HOLD 逐项关闭/未关闭证明

| HOLD | 结果 | 依据 |
|---|---|---|
| HOLD-1 Payload 物理编码 | **未关闭 — BLOCKED** | §4：10 项唯一决策缺失；无法构造完整 payload 示例 |
| HOLD-2 TLV 长度前缀 | **未关闭 — 有倾向性裁决，待确认** | §5：u32be 文本权威更强，但按整体规则不在本文单方面冻结 |
| HOLD-3 外层镜像映射 | **未关闭 — BLOCKED** | §11：`confirmed_record_digest` 关系无依据；外层字段集合 4 vs 8 冲突 |

---

## 15. UNKNOWN / TODO

**UNKNOWN：**
- 是否存在依赖 uint16 读法的已部署接收方（未做部署面审计）。
- WITNESS_ACK payload 是否有本语料之外的物理编码补充定义。

**TODO（待用户/独立审查裁决的唯一决策）：**
1. 裁决 HOLD-2：确认 u32be 为唯一权威并废止 uint16，或给出其他权威依据。
2. 裁决 HOLD-1 的 10 项 payload 物理编码决策（容器、字段集、Receipt 承载、Base64、长度口径、重复键/错误/顺序、canonical 边界）。
3. 裁决 HOLD-3：`confirmed_record_digest` 与字段 9 的关系；外层字段集合（4 或 8）；`activation_*`/`config_version` 是否解禁。
4. 裁决完成后，方可考虑 MVP-02-05-01；本阶段严禁进入。

---

## 16. FINAL STATUS

`BLOCKED`

（本文件为 BLOCKED 证据报告，非冻结规范；未进入 MVP-02-05-01。）
