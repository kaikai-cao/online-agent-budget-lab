# P2.5.1 — Stage E.1-P.1：Future Candidate Evidence & Status Closure
## 文档 1：原始 COMMIT digest 与 Stage B/C/D 数据可用性分析

> 状态：本阶段为只读代码分析 + PROPOSED 裁决材料。本文所有结论均标注证据来源；`FROZEN` 仅指既有正式冻结内容，`PROPOSED` 为待审建议，`UNSPECIFIED_BY_FROZEN_SPEC` 表示冻结规范未规定。
> 固定基线：E.1-P commit `30f48716306204a59257ed367e4efc4696e3e55f`（tree `49417dd575bf8b88d707c578562d669e86c956e8`，parent `a272463501176537039eaa126a0cdfcd1763fc48`）。

---

## 0. 六个实现文件真实路径（任务 §1.2 核对结果）

| 任务清单路径 | 实际路径（相对仓库根） | 存在 | 行数 |
|---|---|---|---|
| `src/online_budget/iam_commit_payload.py` | 同名 | 是 | 321 |
| `src/online_budget/iam_commit_validation.py` | 同名 | 是 | 228 |
| `src/online_budget/iam_commit_prefix.py` | 同名 | 是 | 330 |
| `src/online_budget/iam_commit_index.py` | 同名 | 是 | 377 |
| `src/online_budget/iam_commit_anchor.py` | 同名 | 是 | 401 |
| `src/online_budget/iam_witness_receipt.py` | 同名 | 是 | 365 |

补充发现：仓库另有 `iam_witness_key_resolution.py`、`iam_witness_receipt_semantics.py`、`iam_witness_receipt_verifier.py`，均与本问题相关但不在任务必读清单中，仅只读定位，未改动。

---

## 1. 原始 COMMIT digest（核对任务 §4.1）

### 1.1 冻结计算定义 — 已找到（停止条件 1 不触发）

- **规范**：R3.2.4 §5.3 域分离常量表，`DOMAIN_RECORD` = `49 41 4D 32 2D 52 45 43 4F 52 44 2D 76 31 00`（`IAM2-RECORD-v1\0`），用途 `record_digest = SHA256(DOMAIN_RECORD || record_core)`（原文行 494）；§5.1 摘要链 `payload→payload_digest→record_core→record_digest→signature`（原文行 461）。
- **实现**：`iam_ccj.py:97` `DOMAIN_RECORD = b"IAM2-RECORD-v1\x00"`；`:248` `_sha256_with_domain(domain, value) = sha256(domain + value).digest()`；`:414` `expected_record_digest = _sha256_with_domain(DOMAIN_RECORD, record_core)`；`:449` 写入 `CcjFrame.record_digest`。
- **结论（VERIFIED）**：原始 digest 在 Stage A / CCJ 物理解析阶段即由原始字节和冻结 framing 规则计算得出，早于 Stage B。
  - 是否只依赖原始字节与冻结 framing：**是**（`record_core` = 帧体不含签名，`DOMAIN_RECORD` 冻结）。
  - 是否需要先通过 Stage B 语义验证才能使用：**否**，digest 的计算不依赖 JointDecision 验证或任何 COMMIT 语义绑定。
  - 身份识别 vs 有效性证明：**digest 只用于识别记录身份**（§5.3「不可变派生」、§12.2「可变性修正：不可变派生」）；它不是有效性证明——§18.2.4 第 2 条明确 raw candidate 与未过 Stage B/C 的 COMMIT 不可作为锚点。把「digest 命中」当作语义有效即为混淆两个事实，本阶段明令禁止。

### 1.2 digest 与记录身份的关联强度（停止条件 2 核对）

- **原始记录与 Stage B outcome 的唯一关联**：`CommitValidationOutcome.source_sequence = frame.sequence`（`iam_commit_validation.py:131,192`）；Stage B VALID 的 `CommitValidationFact.frame` 持有完整 `CcjFrame`（含 `raw_bytes`、`record_digest`、`payload_digest`，`iam_ccj.py:193-209`）。
- **Stage B → Stage C 关联**：`CommitPrefixFact.commit_validation_outcome` 直接持有同一 outcome 对象（`iam_commit_prefix.py:300`），并要求 `commit_sequence == outcome.source_sequence`（`:132,191`）。
- **Stage C → Stage D 关联**：`PrefixAwareCommitIndexEntry.commit_validation_outcome` 与 `commit_prefix_fact` 同时持有对象；`_validate_entries` 强制 `fact.commit_validation_outcome is outcome`（`iam_commit_index.py:272`）、`outcome.source_sequence == entry.commit_sequence == fact.commit_sequence`（`:268`）、严格递增 sequence（`:262`）。
- **结论（VERIFIED）**：原始记录与 Stage B/C/D 对象的唯一关联通过 **sequence + 对象 identity** 建立，不通过 digest。该关联可确认（停止条件 2 不触发），但**与「后续绑定阶段能否用 digest 找到未来 COMMIT 对象」是两个不同问题**（见 §2）。

---

## 2. Stage B 验证结果数据可用性（任务 §4.2）

对象定义原文（`iam_commit_validation.py:52-81`）：

```
CommitValidationFact(frozen):
    record_digest: bytes
    activation_id, activation_sequence, config_version
    config_content_identity: tuple[bytes,bytes,bytes]
    commit_payload: CommitPayloadV1
    joint_decision_verification: JointDecisionVerificationResult
    joint_decision_digest: bytes
    frame: CcjFrame

CommitValidationOutcome(frozen):
    status: VALID | INVALID | UNKNOWN
    source_sequence: int
    fact: CommitValidationFact | None
    code: str | None
    diagnostic_code: str | None
```

| 状态 | 构造路径 | fact | 可用数据 | 错误来源 | 可信边界 |
|---|---|---|---|---|---|
| VALID | `:206` 直接构造 | 非 None | 含 `record_digest`、`frame`、activation 三元组、config identity、JD 验证结果、`joint_decision_digest` | 无 code | 单帧密码学+语义绑定已过（Stage A 假设已过）；跨帧/前缀仍由 Stage C/D 决定 |
| INVALID | `_invalid()` `:84-91` | **None** | 仅 `source_sequence`、`code`、`diagnostic_code`；**无 digest、无 frame、无原始记录引用** | 确定性 code（`:34-43`：`UNSUPPORTED_COMMIT_FRAME` / `TRUST_ROOT_SNAPSHOT_MISSING`(仅 UNKNOWN) / `JOINT_DECISION_SCHEMA_INVALID` / `JOINT_DECISION_SIGNATURE_INVALID` / `ACTIVATION_CONFIRMATION_INVALID` / `DECISION_ACTOR_BINDING_MISMATCH` / `DECIDER_BINDING_MISMATCH` / `PAYLOAD_SEMANTIC` 及其 diagnostic） | 确定性失败，不抛全局异常；不得伪装 UNKNOWN（§4.3.1 行 340） |
| UNKNOWN | `_unknown()` `:94-101` | **None** | 仅 `source_sequence`、`code`、`diagnostic_code`；**无 digest、无 frame** | 当前唯一来源 `TRUST_ROOT_SNAPSHOT_MISSING`（`:147-149`，`type(snapshot) is not VerifiedTrustRootSnapshot`） | 证据不足/外部验证状态无法确定；不得掩盖确定性失败；不得静默降级为 MISSING（§18.2.4 第 6 条） |

**核心结论（VERIFIED）**：**INVALID / UNKNOWN 的 Stage B outcome 自身不携带 `record_digest`。** 这是独立审查指出的问题在本实现中的确切位置。因此，"Receipt 字段 9 未匹配到有效前序 anchor ⇒ 一定显式引用未来 COMMIT"在本实现中不能成立——因为即便某未来 COMMIT 的 digest 与字段 9 相同，其 Stage B outcome 也没有可供匹配的 digest 字段。

---

## 3. Stage C 前缀结果数据可用性（任务 §4.3）

对象定义（`iam_commit_prefix.py:69-100`）：`PrefixErrorSource(commit_sequence, error_code, error_class, diagnostic_code)`；`CommitPrefixFact(commit_sequence, commit_validation_outcome, prefix_global_status, prefix_error_source, activation_sequence_state, config_version_state, activation_id_state, applicable_conflicts)`。

| 状态 | 来源 | 可用数据 | 失败候选能否与原始 digest 关联 |
|---|---|---|---|
| PREFIX_VALID | `:194` `_outcome_status(VALID)`；无全局冲突 | 持有 VALID outcome（含 fact → digest/frame） | 能：经 `fact.record_digest` |
| PREFIX_INVALID | Stage B INVALID（`:201-209`）或 Stage C 全局冲突（`:220-293`：activation_sequence 非单调、版本回归、同版本内容分叉、activation_id 重复） | 持有 outcome；`prefix_error_source` 保留原始 code/class/sequence；冲突记 `applicable_conflicts` | **Stage B INVALID 情形：不能**（outcome.fact=None，fact 无 digest 字段）；**Stage C 全局冲突情形：能**（outcome VALID 且 fact 含 digest） |
| PREFIX_UNKNOWN | Stage B UNKNOWN（`:210-218`） | 持有 outcome（fact=None）；error source 记 `STAGE_B_UNKNOWN` | **不能**（同 INVALID） |

**结论（VERIFIED）**：Stage C 没有引入 `record_digest` 字段。失败候选的「原始 digest 关联」完全继承 Stage B：Stage B VALID（含 Stage C 全局冲突条目）可关联；Stage B INVALID/UNKNOWN 不可从 Stage C 对象恢复 digest。前缀传播是单调的（`_worse_status`，`:103-113`），失败来源完整保留（`:295-308`）。

---

## 4. Stage D 索引数据可用性（任务 §4.4）

`PrefixAwareValidatedCommitIndex` / `PrefixAwareCommitIndexEntry`（`iam_commit_index.py:107-116,160-228`）：

| 任务问题 | 当前实现中确实存在的信息 | 理论上可从上游重新计算 | 判断 |
|---|---|---|---|
| 索引是否保存全部原始 COMMIT 位置 | 是，`entries` 保序保留全部条目（含 INVALID/UNKNOWN/冲突），`_by_sequence` 映射 | — | 确实存在 |
| 是否保留 INVALID/UNKNOWN 候选 | 是（`:15-16` 明确「keeps every COMMIT position, including INVALID / UNKNOWN / conflict entries」；`eligible_anchor_candidate=False`） | — | 确实存在 |
| 是否保存原始记录 digest | **仅当 outcome VALID 时**，经 `outcome.fact.record_digest` 间接持有；INVALID/UNKNOWN 条目**无 digest** | 可从 Stage A 的 `CcjFrame.record_digest` 重算（`_sha256_with_domain(DOMAIN_RECORD, record_core)`），但当前对象链不持有该 frame | 必须区分：当前不存在于失败条目；理论可重算≠索引已具备 |
| 是否保存 Stage B outcome | 是，`commit_validation_outcome` | — | 确实存在 |
| 是否保存 Stage C prefix fact | 是，`commit_prefix_fact` | — | 确实存在 |
| 能否通过既有对象恢复候选与原始记录的唯一关联 | **对 VALID 条目能**（fact.frame + sequence identity）；**对 INVALID/UNKNOWN 条目只能靠 sequence**，不能靠 digest | 重算需 Stage A frame，当前调用链未持有 | 部分能，见 §5 |
| 是否有足够信息支持后续引用绑定 | **不足**：字段 9 是 digest，而失败条目无 digest；索引无按 digest 查询的 API（只有 `get_entry(sequence)` / `by_sequence` / `eligible_entries`） | 需上游 frame 或索引扩展 | 不足（PROPOSED 结论） |

索引查询 API 全量（`iam_commit_index.py:193-228`）：`get_entry(sequence)`、`prefix_status_at(sequence)`、`error_sources_at(sequence)`、`is_eligible(sequence)`、`by_sequence`、`eligible_entries`、`validation_outcomes`、`prefix_facts`。**没有按 `record_digest` 查找的入口**——这是"现有索引无法支持 digest 引用绑定"的直接接口证据。

---

## 5. 对象生命周期与调用链（任务 §4.4、§5-A2）

### 5.1 生产调用链搜索（VERIFIED）

对 `src/` 全树搜索四个冻结函数定义/调用：

```
validate_commit_frame(          → 仅 iam_commit_validation.py 定义
validate_commit_prefixes(       → 仅 iam_commit_prefix.py 定义
build_prefix_aware_commit_index(→ 仅 iam_commit_index.py 定义
select_validated_commit_anchor( → 仅 iam_commit_anchor.py 定义
```

`src/` 目录内**无生产装配点**（与 R-A2-R1 的 `PRODUCTION_WIRING_ABSENT` 判定同型）。调用仅出现在四个对应 `tests/test_iam_commit_*.py` 中。

**结论（REPORTED，可独立复核）**：当前不存在"生产调用方已同时持有原始 frame + Stage B outcome + Stage C fact + Stage D index"的实证调用链。任何声称 A2「调用方已持有全部对象」的方案在本基线中缺乏代码证据。

### 5.2 对象生命周期（PROPOSED 描述，基于上述定义推导）

```
Stage A: CcjFrame(raw_bytes, record_core, record_digest, sequence, ...)
   │  （原始 digest 在此产生）
   ├── VALID COMMIT ──> validate_commit_frame ──> outcome(fact=CommitValidationFact, fact.frame=CcjFrame, fact.record_digest)
   ├── INVALID COMMIT ─> outcome(fact=None, code, source_sequence)        ← digest 丢失于对象链
   └── UNKNOWN COMMIT ─> outcome(fact=None, code, source_sequence)        ← digest 丢失于对象链
Stage C: validate_commit_prefixes(outcomes) ──> CommitPrefixFact(outcome=..., prefix_status, sources)  ← 不补 digest
Stage D: build_prefix_aware_commit_index(outcomes, facts) ──> IndexEntry(outcome, fact, ...)           ← 无按 digest 查询
Stage E: select_validated_commit_anchor(index, D.sequence) ──> AnchorSelection(status, ...)
   selector 输入仅 index + sequence；不读 Receipt 字段 9/10（§18.3.3）
Stage E 绑定阶段（九步第 5 步之后）: 字段 9 已验签，才可作为已验签引用事实使用
   ── 但此刻"用字段 9 找哪条未来 COMMIT"所需的 digest 索引并不存在（失败条目无 digest，索引无 digest 查询入口）
```

### 5.3 三个事实的严格区分（任务 §2 核心要求）

| 事实 | 当前能否确定 | 依据 |
|---|---|---|
| F-a 某个未来 COMMIT 记录存在 | 能：Stage D 索引含全部条目（含 `sequence >= D.sequence`） | `iam_commit_index.py:15-16,169-182` |
| F-b 某未来 COMMIT 的原始 digest 与 Receipt 已验签字段 9 匹配 | **对 VALID 条目能**（`fact.record_digest`）；**对 INVALID/UNKNOWN 条目不能**（对象内无 digest，需 Stage A frame 重算） | §1-§4 |
| F-c 该未来 COMMIT 的语义验证与前缀验证结果 | 能：Stage D 条目含 `commit_validation_outcome.status` 与 `prefix_status`（前提是已通过 F-b 定位到该条目） | `iam_commit_index.py:107-116` |

**未闭合点（PROPOSED 标注）**：F-b 在 INVALID/UNKNOWN 未来记录上无法仅凭 Stage B/C/D 对象完成。当前实现不允许把"未找到有效候选"直接推断为"引用了未来 COMMIT"，也不允许把"找到某条记录"当作"该记录有效"；本文不提供绕过路径。

---

## 6. 停止条件自检（任务 §12）

| # | 停止条件 | 判定 | 证据 |
|---|---|---|---|
| 1 | 找不到原始 digest 冻结计算定义 | 不触发 | §5.3 `DOMAIN_RECORD` 与 `record_digest = SHA256(DOMAIN_RECORD \|\| record_core)` 原文；`iam_ccj.py:97,414` |
| 2 | 无法确认原始记录与 Stage B/C outcome 唯一关联 | 不触发 | sequence + `fact.commit_validation_outcome is outcome` 强制校验（`iam_commit_index.py:268,272`） |
| 3 | INVALID/UNKNOWN 候选最终错误码无冻结依据 | 不触发 | §18.2.4 第 6 条 `UNVALIDATED` fail closed / `CONFIG_LAYER_UNKNOWN`；§18.3.3；C-V8/C-V29 |
| 4 | C-V42 双分支无法在九步内区分 | 不触发 | E.1-P 方案 A + §6.6 第 5/6 步验签时序；两分支在同一 selector 输入下由已验签字段 9 区分 |
| 5 | A1/A2 需未授权修改调用链或验证顺序 | 不触发 | 本文只做只读分析，不实施 A1/A2；Phase 0 未创建实现 worktree |
| 6 | 需改 Stage D 索引才能获取证据但规范未授权 | 不触发 | 不改索引；方案 B 仅备选分析 |
| 7 | 多条 digest 匹配记录处理规则无冻结依据 | 不触发 | §18.2.4 第 7 条 AMBIGUOUS 唯一条件 + §18.4.5 索引不变量分类；F9 标 `UNSPECIFIED_BY_FROZEN_SPEC` 而非补造规则 |
| 8 | 规范版本/Register 冲突无法解决 | 不触发 | R3.2.10 与 R3.2.10-R1 九个向量语义逐字一致；Register §8.2/§9 职责边界一致 |
| 9 | Phase 0 Git 门禁不通过 | 不触发 | 见最终报告 Phase 0 表格 |

---

## 7. 终态

本文为 `PROPOSED` 裁决材料的一部分。核心 VERIFIED 结论：原始 digest 在 Stage A 由冻结 framing 计算、不代表语义有效；Stage B/C/D 对象链通过 sequence + identity 保证记录关联，但 INVALID/UNKNOWN 条目**不携带 digest**，索引**无按 digest 查询入口**，生产调用链**不存在于 `src/`**。因此独立审查指出的问题在本基线中得到实证支持。

`P2_5_1_STAGE_E_1_P_1 = READY_FOR_INDEPENDENT_REVIEW`（本阶段交付物，非规范冻结）。
