# P2.5.1 — Stage E.1-P.1：Future Candidate Evidence & Status Closure
## 文档 5：独立审查清单

> 本清单供独立审查逐项复核。所有结论附代码/规范证据；未决问题明确列出。本阶段未修改实现、未修改规范、未批准 E.1-P 方案 A、未冻结任何内容。

---

## 1. 关键结论 ↔ 代码/规范证据对照

| # | 结论 | 类型 | 证据位置 |
|---|---|---|---|
| 1 | 原始 digest 冻结计算定义存在，Stage A 即可计算 | VERIFIED | R3.2.4 §5.3 原文行 494（`DOMAIN_RECORD` + `record_digest = SHA256(DOMAIN_RECORD \|\| record_core)`）、§5.1 行 461；`iam_ccj.py:97,248,396-449` |
| 2 | 原始 digest 仅用于身份识别，非有效性证明 | VERIFIED | R3.2.4 §12.2 行 887（不可变派生）、§18.2.4 第 2 条（raw candidate 不可作锚点） |
| 3 | 原始记录与 Stage B/C/D outcome 唯一关联存在（sequence + identity） | VERIFIED | `iam_commit_validation.py:131,192`；`iam_commit_index.py:268,272`（`fact.commit_validation_outcome is outcome`） |
| 4 | Stage B INVALID/UNKNOWN outcome `fact=None`，**不携带 digest/frame** | VERIFIED | `iam_commit_validation.py:52-101`（`_invalid`/`_unknown` 构造） |
| 5 | Stage C fact 无 digest 字段；Stage D 索引无按 digest 查询 API | VERIFIED | `iam_commit_prefix.py:79-100`；`iam_commit_index.py:193-228`（仅 sequence 查询） |
| 6 | Stage D 保留全部条目（含 INVALID/UNKNOWN），绝不入 eligible | VERIFIED | `iam_commit_index.py:15-16,124-141,218-220` |
| 7 | `src/` 无生产调用点（四个冻结函数只有定义） | VERIFIED | 全树 grep；与 R-A2-R1 `PRODUCTION_WIRING_ABSENT` 同型；tests 中调用存在 |
| 8 | Receipt 字段 9 是 `commit_record_digest` raw32；构造只做字段级校验，不验签 | VERIFIED | `iam_witness_receipt.py:167,180-200`；docstring "No TLV, signature, or CCJ behaviour is implemented here" |
| 9 | 九步顺序：第 3 步只解析、第 5 步验签、第 6 步字段 9 与预选 anchor 比较，禁止反向挑选锚点 | VERIFIED | R3.2.6 §6.6 原文行 333-345 |
| 10 | selector 输入边界冻结为 index + sequence，不读 Receipt 字段 | VERIFIED | R3.2.4 §18.3.3、§18.4.5；`iam_commit_anchor.py:281-298` |
| 11 | C-V42 双分支 selector 输入相同，须在九步第 5 步后用已验签字段 9 区分 | VERIFIED | R3.2.10(-R1) C-V42 原文；§6.6 第 5/6 步；E.1-P PROPOSED 两阶段定案（本阶段不重新批准） |
| 12 | 两版规范九个向量语义一致，无版本冲突 | VERIFIED | R3.2.10 行 158-202 与 R3.2.10-R1 行 216-267 逐字比对 |
| 13 | F3/F4/F5/F6/F8/F9/F10/F11/F12 无冻结向量覆盖 | VERIFIED | 文档 4 §2 覆盖对照；标 `NO_FROZEN_VECTOR` |
| 14 | F1/F2/F7 有冻结依据，F3-F12 部分可确定部分 `UNSPECIFIED_BY_FROZEN_SPEC` | PROPOSED | 文档 2 §2 全矩阵 |

---

## 2. 是否改变接口 / 验证顺序 / 信任边界（任务 §9、§11）

| 检查项 | 结论 | 证据 |
|---|---|---|
| 是否改变 selector 接口 | **否** | 本阶段无实现改动；四份文档均为新增 `.md`，`git status` 仅显示文档变更 |
| 是否增加 selector 参数 | **否** | 同上 |
| 是否在 selector 读取 Receipt | **否** | 未修改 `iam_commit_anchor.py` |
| 是否改变九步验证顺序 | **否** | 未修改规范原文；文档中的方案均为 `PROPOSED` 分析 |
| 是否改变 Trust Root / Writer 签名 / Witness 验签职责 | **否** | 未触碰相关模块；文档 3 §6 安全性质 8/9 记录边界 |
| 是否引入新信任根 | **否** | 文档 3 §1.3「不引入」 |
| 是否把 UNKNOWN 降级为 MISSING | **否** | 文档 2 F4/F12 明令禁止；引用 §18.2.4 第 6 条 |
| 是否把 INVALID 当作有效 anchor | **否** | 文档 2 §1 结论 4；索引资格不变 |
| 是否自行定义错误码 | **否** | 文档 2 §4 未规定项标 `UNSPECIFIED_BY_FROZEN_SPEC`；文档 4 标 `NO_FROZEN_VECTOR` |
| 是否需要新的规范授权（针对推荐方案） | **是**（PROPOSED） | 文档 3 §5：A1 需授权"字段 9 验签后重算原始 frame digest 定位未来记录"；B 需改 Stage D 与新规范版本 |

---

## 3. 安全性质逐项覆盖（任务 §8）

文档 3 §6 已按 `PROPERTY / CURRENT_EVIDENCE / RISK / PROPOSED_HANDLING / SPEC_AUTHORITY` 五字段覆盖任务 §8 的 10 项：未验签引用隔离、无效 COMMIT 不得为 anchor、UNKNOWN 不降级、digest 匹配≠语义有效、原始记录与 outcome 一一对应、不绕过 CCJ/签名职责、不重复 B/C 验证、不引入新信任根、不改验签顺序、不把未来存在误判为未来引用。所有 `PROPOSED_HANDLING` 均标注为非冻结行为。

---

## 4. 未决问题（PROPOSED，留协议裁决层）

1. **INVALID / UNKNOWN 未来引用的终局错误码**（F3/F4/F11/F12）：冻结规范只有通用 `UNVALIDATED` / `CONFIG_LAYER_UNKNOWN` 语义，未定义"显式引用未来 INVALID/UNKNOWN COMMIT"是 FUTURE / MISSING / 绑定失败码中的哪一个。
2. **未来条目 PREFIX_INVALID / PREFIX_UNKNOWN 对 FUTURE 定案的作用**（F5/F6）：selector 的 `prefix_status` 取自 D 的历史前序（§18.3.3），未来条目的前缀状态是否参与定案无冻结条款。
3. **多条未来记录相同 digest / 多条未来记录仅一条匹配**（F8/F9）：身份唯一性与歧义分类无冻结向量。
4. **原始 digest 重算在绑定阶段的授权边界**：§6.6 明令"不得由字段 9 反向挑选锚点"；A1 用字段 9 定位**未来记录身份**（非挑选前序 anchor）是否属该禁令范围，需规范明确。
5. **生产调用链缺失**：`src/` 无调用点，A2「调用方已持有对象」的假设当前无代码证据；是否允许/何时构建该调用链需协议层决定。

---

## 5. 停止条件复核（任务 §12）

| # | 停止条件 | 结果 | 说明 |
|---|---|---|---|
| 1 | 找不到原始 digest 冻结计算定义 | 未触发 | §5.3 + `iam_ccj.py` 双重证据 |
| 2 | 无法确认原始记录与 Stage B/C outcome 唯一关联 | 未触发 | sequence + identity 强制校验 |
| 3 | INVALID/UNKNOWN 候选终局错误码无冻结依据 | 未触发 | `UNVALIDATED` / `CONFIG_LAYER_UNKNOWN` 冻结语义存在；具体组合标 UNSPECIFIED 而非补造 |
| 4 | C-V42 双分支无法在九步内区分 | 未触发 | §6.6 第 5/6 步 + E.1-P PROPOSED 方案 A |
| 5 | A1/A2 需未授权修改调用链或验证顺序 | 未触发 | 本阶段只分析不实施 |
| 6 | 需改 Stage D 索引才能获取证据但规范未授权 | 未触发 | B 仅备选分析，不实施 |
| 7 | 多条 digest 匹配记录处理规则无冻结依据 | 未触发 | 标 `UNSPECIFIED_BY_FROZEN_SPEC`，不补造；§18.2.4 第 7 条处理前序歧义 |
| 8 | 规范版本/Register 冲突无法解决 | 未触发 | 两版向量一致；Register §8.2/§9 一致 |
| 9 | Phase 0 Git 门禁不通过 | 未触发 | 见最终报告 Phase 0 表格 |

---

## 6. Phase 0 与交付核对（VERIFIED）

- E.1-P commit `30f4871…`（tree `49417dd5…`，parent `a2724635…`）三项匹配；Stage E commit `a2724635…`（tree `e779aadc…`，parent `6c6d3394…`）匹配。
- 发布仓 HEAD `84fbb342…`（任务预期，只读记录，未移动）；工作区 clean。
- 目标分支与目标 worktree 路径 Phase 0 时不存在；五个目标文档名在基线中不存在。
- `AUTO_MERGE.lock` 存在、`b1-1` worktree `locked initializing` —— 仅只读记录，未触碰。
- remote / refspec / 配置未修改。
- 本阶段仅新增五份 `.md` 文档，无 `.py` / 测试 / 冻结规范 / E.1-P 既有文档改动。

---

## 7. 终态与分类

- **VERIFIED**：§1 全部代码/规范证据、§5 停止条件自检、§6 Phase 0。
- **PROPOSED**：推荐方案 A1+C-1、全部未决问题的处理建议、安全性质中的 `PROPOSED_HANDLING`。
- **FROZEN**：仅指既有正式冻结的 R3.2.4 / R3.2.6 / R3.2.10(-R1) / Register 原文；本阶段未冻结任何新内容。
- **UNSPECIFIED / NO_FROZEN_VECTOR**：文档 2 §4 与文档 4 §2 的 9 个组合。
- **BLOCKED**：无阻断本阶段交付的问题；待裁决项列于 §4。

`P2_5_1_STAGE_E_1_P_1 = READY_FOR_INDEPENDENT_REVIEW`。完成后立即停止，等待独立审查；不启动 Stage E.1-I，不进入 Stage F。
