# P2.5.1 — Stage E.1-P.1-R1：Protocol Evidence & Status Consistency Revision
## 文档 1：原始 COMMIT digest 与 Stage B/C/D 数据可用性分析（R1-1 / R1-2 修订版）

> 本文件为 Stage E.1-P.1-R1 修订稿。相对 `0b9791a` 基线，本版按独立审查意见 R1-1、R1-2 纠正证据边界：不再把对象内部关联等同于生产调用链关联，不再把 Stage A frame 解析等同于 Writer 签名验证。
> 状态标记统一为：`VERIFIED`（代码/冻结规范直接支持）、`REPORTED`（执行者本地报告）、`PROPOSED`（待协议批准）、`UNSPECIFIED_BY_FROZEN_SPEC`（冻结规范未规定）、`NOT_VERIFIED`（证据不足）、`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`（需新协议授权）。
> 固定父提交：`0b9791a127be5805d773d125db8ee43ab45052e7`。

---

## 0. 七个实现文件真实路径（任务 §6 重新核对）

| 清单路径 | 实际路径 | 存在 | 本轮重新核对的关键点 |
|---|---|---|---|
| `iam_ccj.py` | `src/online_budget/iam_ccj.py` | 是 | 模块头明确"does NOT verify Writer frame signatures"；`parse_ccj_bytes` 只做物理解析+摘要链+sequence 连续 |
| `iam_commit_payload.py` | 同名 | 是 | TLV v1 解码，13 tag，无 digest 计算 |
| `iam_commit_validation.py` | 同名 | 是 | 三态 outcome；INVALID/UNKNOWN `fact=None` |
| `iam_commit_prefix.py` | 同名 | 是 | `CommitPrefixFact` 无 digest 字段；prefix_status 单调 |
| `iam_commit_index.py` | 同名 | 是 | 无按 digest 查询 API |
| `iam_commit_anchor.py` | 同名 | 是 | `prefix_status` 取 `window[-1]`；FUTURE 由 `future` 列表直接触发 |
| `iam_witness_receipt.py` | 同名 | 是 | 字段 9 raw32；构造只做字段级校验，不验签 |

另核对到独立验签模块 `iam_ccj_writer_signature.py`（不在任务清单内，但为 R1-2 的关键证据）：`verify_ccj_writer_signatures` 单独完成 Writer 外层签名验证，且**只有测试调用、无生产装配点**。

---

## 1. 关联状态的三类区分（R1-1 核心修订）

审查意见指出原版"原始记录与 outcome 唯一关联已得到完整验证"是过度概括。本版替换为三类显式分离的状态标记：

| 状态标记 | 含义 | 本基线判定 | 证据 |
|---|---|---|---|
| `VERIFIED_OBJECT_ASSOCIATION` | 现有代码通过 `sequence`、`object identity` 等约束建立的**对象内部**关联 | **VERIFIED**（仅限对象内部） | `iam_commit_validation.py:131,192` `source_sequence = frame.sequence`；`iam_commit_index.py:268` `outcome.source_sequence == entry.commit_sequence == fact.commit_sequence`；`:272` `fact.commit_validation_outcome is outcome` |
| `NOT_VERIFIED_PRODUCTION_WIRING` | 生产代码没有完整调用链，**不能证明真实运行时**已把 Stage A frame、Stage B outcome、Stage C prefix fact、Stage D index 正确装配 | **NOT VERIFIED** | 全树 grep：`validate_commit_frame` / `validate_commit_prefixes` / `build_prefix_aware_commit_index` / `select_validated_commit_anchor` / `verify_ccj_writer_signatures` 在 `src/` **只有定义、无调用点**；调用仅在 `tests/` |
| `MISSING_INVALID_UNKNOWN_DIGEST` | INVALID/UNKNOWN outcome `fact=None`，**不能直接提供原始 digest/frame** | **VERIFIED（缺失事实成立）** | `iam_commit_validation.py:52-101`：`_invalid`/`_unknown` 均构造 `fact=None`；`CommitValidationFact` 是唯一携带 `record_digest`/`frame` 的结构，仅 VALID 持有 |

**修订声明（PROPOSED 表述边界）**：对象内部关联约束存在 ≠ 生产生命周期已完成装配。上述 `VERIFIED_OBJECT_ASSOCIATION` 只在"给定对象已按冻结构造路径产生"的前提下成立；`NOT_VERIFIED_PRODUCTION_WIRING` 表示这一前提在真实运行时的成立性**没有生产代码证据**。原版"唯一关联已得到完整验证"的表述予以撤回，不再使用。

---

## 2. Stage A 信任边界的四状态分离（R1-2 核心修订）

审查意见指出原版把 Stage A frame parsing 与 Writer 签名验证混同。本版按冻结证据分离四个状态，**不得合并**：

| 状态标记 | 含义 | 本基线实现证据 | 是否隐含后续状态 |
|---|---|---|---|
| `FRAME_PARSED` | 物理帧解析成功，`CcjFrame` 各字段被提取（含 `frame_signature` 字节、**但不验证其真伪**） | `iam_ccj.py:327` `parse_ccj_bytes`；`:193-209` `CcjFrame` 字段；模块头"strict physical frame parsing only" | 否 |
| `CHAIN_CHECKED` | `payload_digest`/`record_digest` 自洽、`previous_record_digest` 链与 sequence 连续 | `iam_ccj.py:396` `expected_payload_digest`；`:414` `expected_record_digest`；`:331-332` docstring 明确"does not verify signatures, Trust Root, Bootstrap Anchor, or COMMIT validity" | 否 |
| `WRITER_SIGNATURE_VERIFIED` | 用 Trust Root 的 `writer_key_id` 解析公钥，验证 `frame.frame_signature` over `signature_input` | **独立模块** `iam_ccj_writer_signature.py:242` `verify_ccj_writer_signatures`（先 `verify_trust_root_configuration`，再逐帧验签）；`src/` 无生产调用点 | 否 |
| `DIGEST_RECOMPUTED_FOR_IDENTITY` | 以冻结 `record_digest = SHA256(DOMAIN_RECORD || record_core)` 重算 digest，**仅用于记录身份识别** | R3.2.4 §5.3；`iam_ccj.py:97,248,414`。重算由 §5.3 定义，但**绑定阶段使用重算结果的授权尚未冻结**（见 BLOCKED 项） | 否 |

**修订要点（R1-2）**：
1. `FRAME_PARSED` 与 `CHAIN_CHECKED` **不等于** `WRITER_SIGNATURE_VERIFIED`。`CcjFrame` 被解析，不代表该帧已通过 §6.6 的 Writer 验签——这是两个独立模块、两个独立职责。
2. A1 若使用原始 frame 重算 digest，必须限定：同一记录的来源、`sequence`、`previous_record_digest` 摘要链关系，以及 `WRITER_SIGNATURE_VERIFIED` 状态；**不能仅凭 `FRAME_PARSED` 就进入身份匹配**。
3. 原始 digest 重算**不得**被描述为替代或绕过 Writer 签名验证的路径。§5.3 的 digest 计算是身份识别语义，与 §6.6 第 2 步 Writer 验签是正交要求；digest 自洽检查失败时报 `DIGEST_MISMATCH`（R3.2.4 §5.2），签名失败时报 `WRITER_FRAME_SIGNATURE_INVALID`（§6.6 第 2 步），二者错误码与阶段均不同。
4. 原版 §1.2「Stage A 已验证帧」「已过 §6.6 第 1/2 步」的表述予以撤回，改为上述四状态分离表述。

---

## 3. 原始 COMMIT digest（任务 §4.1，重新核对）

### 3.1 冻结计算定义 — 已找到（VERIFIED）

- 规范：R3.2.4 §5.3 域分离常量表，`DOMAIN_RECORD = 49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00`（`IAM2-RECORD-v1\0`），用途 `record_digest = SHA256(DOMAIN_RECORD || record_core)`（原文行 494）；§5.1 摘要链（行 461）。
- 实现：`iam_ccj.py:97` `DOMAIN_RECORD`；`:248` `_sha256_with_domain`；`:414` `expected_record_digest = _sha256_with_domain(DOMAIN_RECORD, record_core)`。
- **VERIFIED**：digest 在 Stage A 物理解析阶段计算，只依赖原始字节与冻结 framing；不需要先通过 Stage B 语义验证。
- **身份识别 vs 有效性证明**：digest 只用于识别记录身份（§12.2「不可变派生」、§18.2.4 第 2 条 raw candidate 不可作锚点）。把"digest 命中"当作语义有效即为混淆两个事实，本版维持禁止。
- **与 R1-2 的关系**：digest 可计算（`DIGEST_RECOMPUTED_FOR_IDENTITY`）与帧可信（`WRITER_SIGNATURE_VERIFIED`）是不同状态；可计算不意味着可信。

---

## 4. Stage B / C / D 数据可用性（任务 §4.2–4.4，重新核对）

### 4.1 Stage B 三态（`iam_commit_validation.py:52-101`）

| 状态 | fact | 可用数据 | digest/frame 可用性 | 错误码 |
|---|---|---|---|---|
| VALID | 非 None | `record_digest`、`frame`、activation 三元组、config identity、JD 验证、`joint_decision_digest` | 有（`fact.record_digest` + `fact.frame`） | 无 |
| INVALID | **None** | 仅 `source_sequence`、`code`、`diagnostic_code` | **MISSING_INVALID_UNKNOWN_DIGEST** | 确定性 code（`:34-43`） |
| UNKNOWN | **None** | 仅 `source_sequence`、`code`、`diagnostic_code` | **MISSING_INVALID_UNKNOWN_DIGEST** | 当前仅 `TRUST_ROOT_SNAPSHOT_MISSING`（`:147-149`） |

UNKNOWN 不得静默降级为 MISSING（§18.2.4 第 6 条 `CONFIG_LAYER_UNKNOWN` fail closed），本版维持。

### 4.2 Stage C（`iam_commit_prefix.py:79-100`）

`CommitPrefixFact` 字段无 `record_digest`。失败候选能否与原始 digest 关联，完全继承 Stage B：Stage B VALID（含 Stage C 全局冲突条目）可经 `fact.record_digest` 关联；Stage B INVALID/UNKNOWN 不可从 Stage C 对象恢复 digest。前缀单调（`_worse_status` `:103-113`），错误来源完整保留（`:295-308`）。

### 4.3 Stage D（`iam_commit_index.py:107-228`）

| 问题 | 判定 | 标记 |
|---|---|---|
| 保存全部原始 COMMIT 位置 | 是（`entries` 保序保留全部条目，含 INVALID/UNKNOWN/冲突） | VERIFIED |
| 保留 INVALID/UNKNOWN 候选 | 是，但 `eligible_anchor_candidate=False` | VERIFIED |
| 保存原始记录 digest | **仅 VALID 条目**经 `outcome.fact.record_digest` 间接持有；INVALID/UNKNOWN 条目无 | MISSING_INVALID_UNKNOWN_DIGEST |
| 保存 Stage B outcome / Stage C fact | 是 | VERIFIED |
| 通过既有对象恢复候选与原始记录唯一关联 | 对 VALID 条目：`VERIFIED_OBJECT_ASSOCIATION`；对 INVALID/UNKNOWN：仅 sequence，无 digest | 部分 VERIFIED |
| 能否支持后续 digest 引用绑定 | **不足**：查询 API 仅 `get_entry(sequence)` / `prefix_status_at` / `error_sources_at` / `is_eligible` / `by_sequence` / `eligible_entries` / `validation_outcomes` / `prefix_facts`，无按 digest 查询入口 | NOT VERIFIED（能力不存在） |

**必须区分**："当前实现中确实存在的信息"（上表 VERIFIED 项）与"理论上可从上游重新计算的信息"（从 Stage A frame 重算 digest）。后者**不是**当前索引已具备的能力，且需 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` 授权（见文档 3）。

---

## 5. 对象生命周期与调用链（任务 §4.4、§5-A2，R1-1 修订）

### 5.1 生产调用链搜索（VERIFIED）

```
src/ 内全树 grep（本轮重新执行）：
  validate_commit_frame(           → 仅定义
  validate_commit_prefixes(        → 仅定义
  build_prefix_aware_commit_index( → 仅定义
  select_validated_commit_anchor(  → 仅定义
  verify_ccj_writer_signatures(    → 仅定义（独立模块）
调用点仅见于 tests/ 对应测试文件。
```

**判定：`NOT_VERIFIED_PRODUCTION_WIRING`**（非"不存在设计"，而是"生产装配无代码证据"）。原版称"与 R-A2-R1 PRODUCTION_WIRING_ABSENT 同型"仅作类比；本版明确本阶段的精确标记是 `NOT_VERIFIED_PRODUCTION_WIRING`，不作更强的"运行时一定不存在"断言。

### 5.2 生命周期（PROPOSED 描述，标注四种状态）

```
Stage A parse_ccj_bytes:  CcjFrame(FRAME_PARSED + CHAIN_CHECKED，record_digest 可算 = DIGEST_RECOMPUTED_FOR_IDENTITY)
   │  注意：此处尚未 WRITER_SIGNATURE_VERIFIED
   ├─ 正确装配需独立调用 verify_ccj_writer_signatures（当前生产无此调用）
   │
   ├─ VALID COMMIT → validate_commit_frame → outcome(fact 含 record_digest/frame)
   ├─ INVALID       → outcome(fact=None)        ← MISSING_INVALID_UNKNOWN_DIGEST
   └─ UNKNOWN       → outcome(fact=None)        ← MISSING_INVALID_UNKNOWN_DIGEST
Stage C → CommitPrefixFact（不补 digest）
Stage D → IndexEntry（无 digest 查询入口）
Stage E → AnchorSelection（只读 index + sequence，不读 Receipt）
九步第 5 步后：字段 9 已验签可信，但"用其反向定位未来记录"需 BLOCKED_PENDING_PROTOCOL_AUTHORIZATION
```

### 5.3 三个事实的严格区分（任务 §2）

| 事实 | 判定 | 依据 |
|---|---|---|
| F-a 某未来 COMMIT 记录存在 | VERIFIED（索引保留全部条目） | `iam_commit_index.py:15-16,169-182` |
| F-b 其原始 digest 与已验签字段 9 匹配 | VALID 条目：经 `fact.record_digest` 可；INVALID/UNKNOWN：`MISSING_INVALID_UNKNOWN_DIGEST`，且反向定位需协议授权 | §1-§4；文档 3 |
| F-c 该 COMMIT 的 Stage B/C 状态 | 可经 outcome.status / prefix_status 读取，**前提是先用 F-b 定位条目** | `iam_commit_index.py:107-116` |

**未闭合点**：F-b 在 INVALID/UNKNOWN 未来记录上无法仅凭 Stage B/C/D 对象完成；且即便 VALID 条目，用字段 9 反向定位是否属于 §6.6 "不得由字段 9 反向挑选锚点"的禁令范围，标记为 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`。本版不提供绕过路径。

---

## 6. 终态

本文为 `P2_5_1_STAGE_E_1_P_1_R1` 裁决材料的一部分。核心 VERIFIED 结论：原始 digest 在 Stage A 由冻结 framing 计算、只作身份识别；对象内部关联存在（`VERIFIED_OBJECT_ASSOCIATION`）但生产装配未验证（`NOT_VERIFIED_PRODUCTION_WIRING`）；INVALID/UNKNOWN 条目缺 digest（`MISSING_INVALID_UNKNOWN_DIGEST`）；Stage A 解析不等于 Writer 验签（四状态分离）。

`P2_5_1_STAGE_E_1_P_1_R1 = READY_FOR_INDEPENDENT_REVIEW`（PROPOSED 裁决材料，非 FROZEN）。
