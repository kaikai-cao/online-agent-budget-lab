# P2.5.1 — Stage E.1-P.1-R1：Protocol Evidence & Status Consistency Revision
## 文档 5：独立审查清单（五项意见逐项修订对照）

> 本清单供独立审查逐项复核五项审查意见的修正。相对 `0b9791a` 基线，本版逐项给出修正前后对照、证据位置与状态标记。本阶段未修改实现、未修改规范、未批准 E.1-P 方案 A、未冻结任何内容。

---

## 1. 五项审查意见修正前后对照（任务 §4）

### R1-1：区分对象关联与生产生命周期关联

| 项 | 内容 |
|---|---|
| 修正前 | "原始记录与 Stage B/C/D 对象的唯一关联通过 sequence + 对象 identity 建立……该关联可确认（停止条件 2 不触发）"；存在"唯一关联已得到完整验证"的过度概括 |
| 修正后 | 三类显式分离：`VERIFIED_OBJECT_ASSOCIATION`（对象内部关联，VERIFIED）、`NOT_VERIFIED_PRODUCTION_WIRING`（生产装配无代码证据，NOT VERIFIED）、`MISSING_INVALID_UNKNOWN_DIGEST`（INVALID/UNKNOWN `fact=None`，VERIFIED 缺失事实）。撤回"完整验证"表述 |
| 证据 | `iam_commit_validation.py:131,192`；`iam_commit_index.py:268,272`；`src/` 全树 grep（四个函数 + verify_ccj_writer_signatures 只有定义） |
| 位置 | 文档 1 §1、§5；文档 3 §2 |

### R1-2：准确描述 Stage A 信任边界

| 项 | 内容 |
|---|---|
| 修正前 | "Stage A 已验证帧""已过 §6.6 第 1/2 步""digest 重算只使用 Stage A 已验证帧的冻结 framing"——把 frame parsing 与 Writer 验签混同 |
| 修正后 | 四状态分离：`FRAME_PARSED`、`CHAIN_CHECKED`、`WRITER_SIGNATURE_VERIFIED`、`DIGEST_RECOMPUTED_FOR_IDENTITY`，明确互不隐含；A1 须限定同记录来源/sequence/摘要链/验签状态；digest 重算不得替代或绕过 Writer 验签 |
| 证据 | `iam_ccj.py:1-10`（模块头"does NOT verify Writer frame signatures"）、`:327`、`:396,414`、`CcjFrame.signature_input` docstring "not verified in MVP-01"；独立模块 `iam_ccj_writer_signature.py:242`；两错误码 `DIGEST_MISMATCH` vs `WRITER_FRAME_SIGNATURE_INVALID` |
| 位置 | 文档 1 §2；文档 3 §1.2、§6 第 6 项 |

### R1-3：修正停止条件 2、3、4

| 项 | 修正前 | 修正后 | 证据/位置 |
|---|---|---|---|
| SC2 | 笼统"未触发（关联可确认）" | 分层：对象内部 VERIFIED / 生产装配 NOT VERIFIED / digest MISSING；**不笼统声称完全未触发** | 文档 1 §1；文档 2 §4 |
| SC3 | "未触发（UNVALIDATED/CONFIG_LAYER_UNKNOWN 存在）" | 通用语义存在 ≠ 具体终局码冻结；F3/F4/F11/F12 继续 `UNSPECIFIED_BY_FROZEN_SPEC`；**不用通用语义替代具体裁决** | 文档 2 §4、§5 |
| SC4 | "未触发（信息层可区分 + E.1-P 方案 A）" | `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`：信息层可区分；selector 不读 Receipt、Stage D 无 digest 反查；第 5 步后字段 9 可信不自动授权反向定位；遵守"不得由字段 9 反向挑选锚点"；**不得标已通过** | §6.6 第 5/6 步；`iam_commit_anchor.py:281-298`、`iam_commit_index.py:193-228`；文档 2 §4、文档 4 §1.1 |

### R1-4：修正 F5/F6 前缀语义

| 项 | 内容 |
|---|---|
| 修正前 | 将历史前缀优先级与"未来条目 PREFIX_INVALID/UNKNOWN 阻止 FUTURE 定案"混写，存在"已由冻结规范强制规定"的表述倾向 |
| 修正后 | 明确区分**历史前序前缀** `PREFIX_INVALID/PREFIX_UNKNOWN` 与**未来候选自身**前缀；历史优先级不得外推到未来候选；F5/F6 继续 `UNSPECIFIED_BY_FROZEN_SPEC`；删除"已由冻结规范强制规定"的表述 |
| 证据 | `iam_commit_anchor.py:317-323`（`prefix_status` 取 `window[-1]`，未来条目不进入）；§18.3.3（prefix_status 来自 D 的历史前缀） |
| 位置 | 文档 2 §1 第 5 项、§2 F5/F6、§3 限制说明；文档 4 §2 F5/F6 |

### R1-5：修正 A1+C-1 与 C-V42 方案结论

| 项 | 内容 |
|---|---|
| 修正前 | A1+C-1 称为"推荐最小改动路径/完整闭合"；C-V42 双分支"可在九步内区分"（近似已通过） |
| 修正后 | A1+C-1 标为**局部候选方案**：A1 需额外协议授权（验签后用字段 9 对 Stage A 记录做身份匹配）；C-1 仅处理可定位的 VALID+PREFIX_VALID 未来记录；INVALID/UNKNOWN 无 digest 证据不得推断为 MISSING、UNKNOWN 不得降级；C-V42 双分支标"信息上可区分、当前冻结流程授权未闭合"（`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`）；未来多重 digest 匹配不套用前序 AMBIGUOUS |
| 证据 | §6.6 第 6 步；`iam_commit_index.py` 无 digest 查询；`iam_commit_validation.py` `fact=None` |
| 位置 | 文档 3 §5、§4 C-1；文档 4 §1.1、§2 F8/F9 |

---

## 2. 关键结论 ↔ 代码/规范证据（重新核对）

| # | 结论 | 标记 | 证据 |
|---|---|---|---|
| 1 | 原始 digest 冻结定义存在，Stage A 可算 | VERIFIED | R3.2.4 §5.3 行 494；`iam_ccj.py:97,248,414` |
| 2 | 原始 digest 仅身份识别，非有效性证明 | VERIFIED | §12.2、§18.2.4 第 2 条 |
| 3 | 对象内部关联存在 | VERIFIED_OBJECT_ASSOCIATION | `iam_commit_index.py:268,272` |
| 4 | 生产装配无代码证据 | NOT_VERIFIED | `src/` 全树 grep（五个函数只有定义） |
| 5 | INVALID/UNKNOWN 无 digest/frame | MISSING_INVALID_UNKNOWN_DIGEST | `iam_commit_validation.py:52-101` |
| 6 | Stage A 解析 ≠ Writer 验签 | VERIFIED（四状态） | `iam_ccj.py` 模块头 vs `iam_ccj_writer_signature.py:242` |
| 7 | Stage D 保留全部条目但无 digest 查询 API | VERIFIED | `iam_commit_index.py:15-16,193-228` |
| 8 | selector prefix_status 取前序 window[-1] | VERIFIED | `iam_commit_anchor.py:317-323` |
| 9 | 字段 9 构造仅字段级校验、不验签 | VERIFIED | `iam_witness_receipt.py:167,180-200` |
| 10 | 九步第 5 步验签、第 6 步比较且禁反向选锚点 | VERIFIED | R3.2.6 §6.6 |
| 11 | C-V42 双分支信息可区分、授权未闭合 | BLOCKED_PENDING_PROTOCOL_AUTHORIZATION | C-V42 原文 + §6.6 + 无 digest 反查接口 |
| 12 | 两版九向量语义一致 | VERIFIED | R3.2.10 / R3.2.10-R1 逐字比对 |
| 13 | 9 个 F 组合无冻结向量 | NO_FROZEN_VECTOR | 文档 4 §2 |

---

## 3. 状态标记一致性检查（任务 §5）

| 标记 | 使用位置 | 是否合规 |
|---|---|---|
| `VERIFIED` | 代码/规范直接支持的结论 | 是 |
| `REPORTED` | 发布仓 HEAD 84fbb342、remote-tracking ref 限制 | 是 |
| `PROPOSED` | A1+C-1 局部候选、C-1/C-2、待裁决建议 | 是；未改写为 FROZEN/APPROVED |
| `UNSPECIFIED_BY_FROZEN_SPEC` | F3/F4/F5/F6/F8/F9/F10/F11/F12 具体终局组合 | 是 |
| `NOT_VERIFIED` | 生产装配、索引 digest 反查能力 | 是 |
| `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` | SC4、C-V42 双分支定位、A1 字段 9 使用授权 | 是 |

未出现将 PROPOSED 改写为 FROZEN/APPROVED 的表述。

---

## 4. 验收标准逐项对照（任务 §9）

| # | 标准 | 结果 |
|---|---|---|
| 1 | 五项审查问题逐项修正 | 满足（本文 §1） |
| 2 | 五份文档状态标记一致 | 满足（本文 §3） |
| 3 | 不再把对象内部关联等同生产调用链关联 | 满足（R1-1） |
| 4 | 不再把 Stage A frame parsing 等同 Writer 验签 | 满足（R1-2） |
| 5 | 停止条件 2/3/4 不再笼统标未触发 | 满足（R1-3） |
| 6 | F5/F6 不错误外推历史前缀优先级 | 满足（R1-4） |
| 7 | A1+C-1 明确标局部候选 | 满足（R1-5） |
| 8 | C-V42 明确标需协议授权 | 满足（R1-5） |
| 9 | INVALID/UNKNOWN 不被推断为 MISSING | 满足（文档 2 F3/F4/F11/F12） |
| 10 | 未新增错误码/未改冻结规范或实现 | 满足（最终报告 Git 核验） |
| 11 | Git 变更严格符合白名单 | 满足（最终报告 Git 核验） |
| 12 | 提交、远端 SHA 和 parent 核验完成 | 满足（最终报告 Git 核验） |

---

## 5. 停止条件复核（任务 §10）

| 停止条件 | 结果 | 说明 |
|---|---|---|
| 原始代码与文档结论无法对应 | 未触发 | 七个实现文件 + 独立验签模块原文逐项重核 |
| 冻结规范原文与既有裁决冲突 | 未触发 | R3.2.4/R3.2.6/R3.2.10(-R1)/Register 原文重核；两版向量一致 |
| 修订需修改实现或冻结规范 | 未触发 | 仅改五份 `.md` |
| 无法确定 Writer 签名验证职责边界 | 未触发 | `iam_ccj.py` 模块头"不验签" + 独立模块明确职责 |
| 需新增错误码或未经授权状态优先级 | 未触发 | 未规定项标 `UNSPECIFIED_BY_FROZEN_SPEC`，不补造 |
| Git Phase 0 门禁失败 | 未触发 | 见最终报告 |
| 需触碰旧 worktree 或发布仓 HEAD | 未触发 | 发布仓 HEAD 仍 84fbb342…，只读记录 |

---

## 6. 未决问题（PROPOSED，留协议裁决层）

1. **INVALID/UNKNOWN 未来引用终局错误码**（F3/F4/F11/F12）：通用 `UNVALIDATED`/`CONFIG_LAYER_UNKNOWN` ≠ 具体终局码。
2. **未来候选自身 PREFIX_INVALID/UNKNOWN 对 FUTURE 定案的作用**（F5/F6）：历史前缀优先级不得外推。
3. **多条未来记录匹配**（F8/F9）：身份唯一性与歧义分类无冻结依据，不套用前序 AMBIGUOUS。
4. **原始 digest 重算与字段 9 反向定位的授权边界**：§6.6 "不得由字段 9 反向挑选锚点"是否涵盖"定位未来记录身份" → `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`。
5. **生产调用链缺失**：`NOT_VERIFIED_PRODUCTION_WIRING`，A2 假设无代码证据。

---

## 7. 终态

`P2_5_1_STAGE_E_1_P_1_R1 = READY_FOR_INDEPENDENT_REVIEW`。完成后立即停止，等待独立审查；不启动 Stage E.1-I，不进入 Stage F。
