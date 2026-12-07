# P2.5.1 — Stage E.1-P.1-R1：Protocol Evidence & Status Consistency Revision
## 文档 3：引用绑定方案比较（A1 / A2 / B / C）— R1-2 / R1-5 修订版

> 本文件为 R1 修订稿。相对 `0b9791a` 基线，本版按 R1-2 分离 Stage A 信任边界（frame parsed ≠ Writer 验签），按 R1-5 将 A1+C-1 降为"局部候选方案"、将 C-V42 标为"信息上可区分、当前冻结流程授权未闭合"。
> **本阶段不批准 E.1-P 方案 A、不冻结规范、不修改任何实现。** 以下方案均为 `PROPOSED` 待审建议；任何"推荐"都不代表已获授权。

---

## 0. 问题重述（任务 §2）

当 D 显式引用未来 COMMIT digest 时，绑定阶段如何可靠识别该未来 COMMIT 并区分其状态，同时不破坏验签顺序与 Stage B/C/D 职责？三个事实必须分开（文档 1 §5.3）：

1. 未来记录存在 → 索引可确认（VERIFIED）；
2. 其原始 digest 与已验签字段 9 匹配 → VALID 条目经 `fact.record_digest` 可；INVALID/UNKNOWN `MISSING_INVALID_UNKNOWN_DIGEST`，且反向定位 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`；
3. 该 COMMIT 的语义/前缀状态 → 可经 outcome/prefix 读取，**前提是先用事实 2 定位条目**。

---

## 1. 方案 A1：绑定阶段读取原始 COMMIT 记录（PROPOSED，局部候选）

### 1.1 设计描述
九步第 5 步内层验签后，以已验签字段 9 为引用身份，对 Stage A 原始记录按冻结 `record_digest = SHA256(DOMAIN_RECORD || record_core)` 重算 digest，关联 Stage B outcome / Stage C prefix fact，按冻结规则定案。

### 1.2 R1-2 强制信任边界（修订核心）
A1 的重算与使用必须满足以下四状态分离，**不得合并**：

| 状态 | 要求 | 本基线证据 |
|---|---|---|
| `FRAME_PARSED` | 帧已由 `parse_ccj_bytes` 物理解析 | `iam_ccj.py:327` |
| `CHAIN_CHECKED` | `payload_digest`/`record_digest` 自洽、prev 链与 sequence 连续 | `iam_ccj.py:396,414` |
| `WRITER_SIGNATURE_VERIFIED` | 必须由独立模块 `verify_ccj_writer_signatures` 完成，**不能由前两状态推断** | `iam_ccj_writer_signature.py:242`；`src/` 无生产调用点 |
| `DIGEST_RECOMPUTED_FOR_IDENTITY` | 重算仅用于身份识别，不替代验签 | §5.3 |

**A1 必须限定**：同一记录的来源、`sequence`、`previous_record_digest` 摘要链关系，以及 `WRITER_SIGNATURE_VERIFIED` 状态；不能仅凭 `FRAME_PARSED`/`CHAIN_CHECKED` 进入身份匹配。**digest 重算不得被描述为替代或绕过 Writer 签名验证的路径**：digest 自洽失败报 `DIGEST_MISMATCH`，签名失败报 `WRITER_FRAME_SIGNATURE_INVALID`，阶段与错误码不同。

### 1.3 六项论证（R1 修订）

| 论证项 | 结论 |
|---|---|
| 违反 selector 输入边界？ | 不违反：selector 仍只接受 index + sequence；A1 在 selector 返回后、验签阶段进行 |
| 违反九步顺序？ | 顺序本身不变；但"重算 digest 定位未来记录"是新增动作，是否属于第 6 步比较的一部分需协议确认 → `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |
| 违反 Stage B/C/D 职责？ | 不重做 B/C/D 语义；重算是 §5.3 帧级 digest，不重验 JD、不重传前缀 |
| TOCTOU / 身份替换？ | 存在风险：必须限定同一已验签记录来源（含 WRITER_SIGNATURE_VERIFIED）；当前 `NOT_VERIFIED_PRODUCTION_WIRING`，无法验证约束已落实 |
| 确保记录与已验证日志位置一致？ | 需 sequence + prev 链 + 帧验签绑定；**PROPOSED**，非现有实现 |
| 需要新规范授权？ | **是**：§6.6 明令"不得由字段 9 反向挑选锚点"；A1 用字段 9 定位**未来记录身份**（非前序 anchor）是否属该禁令，需协议明确 → `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` |

### 1.4 可信数据来源
- 允许（且需满足 R1-2 四状态）：已过 `FRAME_PARSED`/`CHAIN_CHECKED`/`WRITER_SIGNATURE_VERIFIED` 的 `CcjFrame`；已验签字段 9；既有 Stage B/C/D 对象。
- 禁止：未验签 Receipt 字段（第 3 步前）；未过 CCJ 结构验证的原始字节；未验签 activation 三元组。
- 不引入：新信任根、新签名方案、新 digest 算法。

---

## 2. 方案 A2：调用方复用既有验证对象（PROPOSED，局部候选）

### 2.1 实证核对
`src/` 中 `validate_commit_frame` / `validate_commit_prefixes` / `build_prefix_aware_commit_index` / `select_validated_commit_anchor` / `verify_ccj_writer_signatures` **只有定义、无生产调用点**；调用仅在 `tests/`。判定 `NOT_VERIFIED_PRODUCTION_WIRING`："调用方已持有全部对象"缺乏生产代码证据。

### 2.2 数据缺口
即便假设持有对象：VALID 条目可经 `fact` 定位；INVALID/UNKNOWN `fact=None` → `MISSING_INVALID_UNKNOWN_DIGEST`。**A2 单独不能闭合 F3/F4/F11/F12**，除非补充 A1 的 Stage A 重算（需授权）或方案 B 的索引扩展。

### 2.3 接口/顺序
不改 selector、不改九步；但依赖"调用方持有对象"这一 `NOT_VERIFIED` 前提。

---

## 3. 方案 B：扩展 Stage D 索引（备选，不实施）

| 维度 | 分析 |
|---|---|
| 保存原始 digest | 是（含 INVALID/UNKNOWN，从 Stage A frame 取，且需满足 R1-2 四状态） |
| 保存失败候选身份 | 是（当前只有 sequence + code） |
| 改变索引语义 | 是：从"outcome+fact 配对与资格推导"扩展为"身份反查"，需新规范版本 |
| 影响 Stage D 冻结边界 | 是：`build_prefix_aware_commit_index(outcomes, prefix_facts)` 输入不含 frame，需改签名或注入 |
| 本阶段动作 | **不实施、不修改索引**（任务 §11 禁止） |

---

## 4. 方案 C：其他方案（PROPOSED）

**C-1「限定 FUTURE 定案只在 VALID+PREFIX_VALID 未来记录」**：
- 仅 F2（及 F8/F10 中匹配的 VALID 未来记录）可定案 FUTURE；F3/F4/F5/F6/F11/F12 按各自 fail-closed/未规定处理。
- **R1-5 限制**：C-1 只能对**可定位**的 VALID+PREFIX_VALID 未来记录提供有限处理；INVALID/UNKNOWN 若没有原始 digest 证据，**不能被推断为 MISSING**，UNKNOWN **不得静默降级为 MISSING**。
- **未来记录的多重 digest 匹配不得套用前序 anchor 的 AMBIGUOUS 规则**（R1-5）。

**C-2「FUTURE 信号分级返回」**：selector 返回对象附加未来条目 sequence 列表（非 digest、不读 Receipt）。不增加输入参数；但 INVALID/UNKNOWN 条目即使给出 sequence 也无 digest，F3/F4/F11/F12 仍不闭合。需协议明确返回字段语义。

---

## 5. 方案结论（R1-5 修订核心）

**A1+C-1 只能标记为局部候选方案，不得称为完整闭合方案。** 具体限制：

1. A1 **需要额外协议授权**，才能在验签后使用字段 9 对 Stage A 原始记录做身份匹配 → `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`；且须满足 R1-2 四状态（含 WRITER_SIGNATURE_VERIFIED）。
2. C-1 仅能对**可定位的** VALID+PREFIX_VALID 未来记录提供有限处理；对 INVALID/UNKNOWN 无原始 digest 证据的情形不提供终局裁决。
3. INVALID/UNKNOWN **不得被推断为 MISSING**；UNKNOWN **不得静默降级为 MISSING**。
4. **C-V42 双分支只能标记为"信息上可区分，当前冻结流程授权未闭合"**（`BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`），不标记为已通过、不宣称可实施。
5. 未来记录多重 digest 匹配不得套用前序 AMBIGUOUS 规则（R1-5）。
6. selector 接口、七级优先级、九步顺序均不改变；不批准 E.1-P 方案 A、不冻结任何规范。

不推荐 A2 单独使用（无生产装配证据 + digest 缺口）；不推荐 B 在本阶段实施（改 Stage D 冻结边界）；C-2 作为可选增强留审查决定。

---

## 6. 安全边界分析（任务 §8）

`PROPERTY` / `CURRENT_EVIDENCE` / `RISK` / `PROPOSED_HANDLING`（非冻结）/ `SPEC_AUTHORITY`

| # | PROPERTY | CURRENT_EVIDENCE | RISK | PROPOSED_HANDLING | SPEC_AUTHORITY |
|---|---|---|---|---|---|
| 1 | 未验签引用不影响 selector | `iam_commit_anchor.py:281-298` 仅 index+sequence | 无（接口层闭合） | 保持冻结接口 | §18.3.3、§6.6 |
| 2 | 无效 COMMIT 不能成为 anchor | `_expected_eligibility` 要求 VALID+PREFIX_VALID | 无（不变量强制） | 不放宽资格 | §18.2.4 第 2 条 |
| 3 | UNKNOWN 不得降级为 MISSING | selector `:335-343` 单独 unknown_code | 未来 UNKNOWN 终局未规定（F4/F12） | 保留 UNKNOWN 分支；不得推断为 MISSING | §18.2.4 第 6 条 |
| 4 | digest 匹配 ≠ 语义有效 | §5.3 仅身份；frame 仅 VALID 持有 | 把命中当有效性 | 身份匹配后必须读 outcome/prefix | §5.3、§18.2.4 第 2 条 |
| 5 | 记录与 outcome 一一对应 | `fact.commit_validation_outcome is outcome`、三重 sequence 相等 | 对象层错配 | 保持 identity+sequence 校验；**但生产装配 `NOT_VERIFIED`** | §18.2.3、R5.1.8.5 |
| 6 | 不绕过 CCJ 链与 Writer 签名 | 摘要链在 `iam_ccj.py`；验签在独立模块 | **R1-2：把 FRAME_PARSED 当验签** | 四状态分离；A1 需 WRITER_SIGNATURE_VERIFIED；digest 重算不替代验签 | §5.3、§6.6 第 1/2 步 |
| 7 | 不重复 B/C 验证 | 模块职责声明 | A1 被误解为重验语义 | 重算仅身份识别 | §4.3.1、§18.2.2 表 C |
| 8 | 不引入新信任根 | 字段 9 用第 4 步公钥第 5 步验签；digest 用 §5.3 | 新签名域 | 不加参数/签名域 | §6.6 第 4/5 步 |
| 9 | 不改验签顺序 | §6.6 九步 | 验签前用字段 9 | A1 动作限第 5 步成功后；第 3 步仍只解析 | §6.6 第 3/5/6 步 |
| 10 | 不把未来存在误判为未来引用 | `iam_commit_anchor.py:312,348` 直接由 future 定 FUTURE | 任意未来 COMMIT → FUTURE | FUTURE 降为中间信号 + 已验签字段 9 定案（`PROPOSED`）；定位需 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION` | §18.2.4 第 6 条、C-V42 |

---

## 7. 结论

本阶段**不批准** E.1-P 方案 A，**不冻结**规范。A1+C-1 为 `PROPOSED` 局部候选；A2 需生产装配证据；B 需新规范版本；F3/F4/F5/F6/F8/F9/F10/F11/F12 保持 `UNSPECIFIED_BY_FROZEN_SPEC`；C-V42 保持 `BLOCKED_PENDING_PROTOCOL_AUTHORIZATION`。最小待裁决问题见文档 5。

`P2_5_1_STAGE_E_1_P_1_R1 = READY_FOR_INDEPENDENT_REVIEW`。
