# P2.5.1-R5.1.8 — DEC01–03 Integration Closure Register

> 本文件是 **DEC01 / DEC02 / DEC03 / DEC04 设计结论的整合关闭登记册**。R5.1.8 前序轮次用它形成正式规范修订前的唯一清单；本轮按已通过独立审查的登记结论，正式修订 R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 并同步本登记册。
> 本轮不修改 `src/` 与 `tests/`，不启动 B6-C，不实现 WITNESS_ACK decoder，不发明 WITNESS_ACK 外层物理编码。
> 本轮固定 parent：`92b69b9b58d8fc28e3b396b5b944ffb2a5b8c163`（parent tree `8cca62b52a1bc097c18e157221a3c984652d2799`）；目标状态：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`。前序 parent `bbe0cff4ad5971768b9928e4601f41625584fa14` / `0288eb9cf933f9cad58c71075960578bb92fc372` / `a58fa01e7cf4e2bac29b2a2a00f57ba92862efa3` / `d6556ace99a1d816a214c38cc83ada3ccc950fe5` / `eb6238a5ad78541421b5ba42cd34fe7ce2ef1a72` 及其状态仅作历史记录。
> 状态纪律：`VERIFIED` = 固定 parent 实读或 Git 可核验事实；`REPORTED` = 本地门禁/自检；`PROPOSED` = 本登记建议，待整合审查；`BLOCKED` = 需正式决议或实现才能推进；`TODO` = 尚未实现；`APPROVED` = 审查后的正式批准，**本登记中仅 `D2-AUTH-001`（WITNESS_ACK 四项）使用该状态**。

---

## 1. 固定基线、Phase 0 门禁与证据等级

### 1.1 固定基线

| 项目 | 值 | 证据 |
|---|---|---|
| 仓库 | `D:/Research/_publish/online-agent-budget-lab` | `REPORTED` |
| origin | `https://github.com/kaikai-cao/online-agent-budget-lab.git` | `REPORTED` |
| 固定 parent（本轮修正） | `80b9cef20e289a78978222051b72c780df88177e` | `VERIFIED` |
| parent tree | `6f9bfea19da15b973f59fc2e8e590994f3118c48` | `VERIFIED` |
| parent 主题 | `docs(iam): add DEC01-03 integration closure register` | `VERIFIED` |
| 被修正文件 blob（修正前） | `18e3319cf5f9389df24a501b5ee435426e79605f` | `VERIFIED` |
| 上一轮基线（仅记录，不重开） | commit `2f99bb2aa13bbf843bf83428de57d1ea00e1cc90` / tree `abea1f7ae3e0c9a73d65d80cbc3b834790f49477` | `VERIFIED` |
| 目标分支 | `p2-5-1-r5-1-8-dec01-03-register-review-correction` | `REPORTED` |
| 目标 worktree | `D:/Research/online-agent-budget-lab-dec01-03-register-review-correction` | `REPORTED` |
| 唯一修改文件 | `docs/research/DEC01-03-INTEGRATION-CLOSURE-REGISTER.md` | `REPORTED` |

前序登记轮次为独立审查后的**顺序修正**：修复 DEC03 §6.1 中"内层验签早于可信公钥解析"的依赖倒置，并把无状态步骤由 8 步扩展为 9 步；不重开 D-1、D-2、三方 digest 等式或 counter 状态机。R5.1.8 本轮据该已审结论执行正式规范写入，并新增 `ValidatedCommitAnchor` 与发行端/验证端 counter 状态边界，避免跨文档循环依赖。

### 1.2 Phase 0 门禁（只读，全部通过）

| # | 门禁 | 结果 |
|---|---|---|
| 1 | 发布仓 origin 与固定 URL 一致 | PASS |
| 2 | 固定 parent 存在且对象类型为 commit | PASS |
| 3 | parent tree = `6f9bfea19da15b973f59fc2e8e590994f3118c48` | PASS |
| 4 | DEC01 REV1 / DEC02 REV2 / DEC03 / DEC04 REV2 blob 匹配 | PASS |
| 5 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 存在且 blob 匹配 | PASS |
| 6 | 目标本地分支不存在 | PASS |
| 7 | 目标远端分支不存在（`ls-remote --heads` 无输出） | PASS |
| 8 | 目标 worktree 路径不存在 | PASS |
| 9 | 发布仓 `git status --porcelain` 为空 | PASS |
| 10 | 既有 worktree 已记录；locked `b1-1` 与 `AUTO_MERGE.lock` 仅记录、未触碰 | PASS |

### 1.3 证据等级

- Git commit / parent / tree / blob、固定文件原文：`VERIFIED`。
- 本地门禁、自检、交叉核对、worktree 状态：`REPORTED`。
- 本登记提出的 D-1/D-2 建议、验证顺序、事务方案、规范修改语句：`PROPOSED`（例外：D-2 的 `(0x0002,2)` 四项已由 `D2-AUTH-001` 升级为 `APPROVED`，见 §5.2 / §5.4）。
- 正式规范修订、WITNESS_ACK 端到端实现、B6-C、counter 持久化：`BLOCKED` / `TODO`。

---

## 2. 输入文件与 blob 对照

### 2.1 设计输入

| 材料 | Commit | 文件 | Blob | 状态 |
|---|---|---|---|---|
| DEC01 REV1 | `af51b85cecf3c805e65a466b7c60333b630954c2` | `docs/research/DEC01-COMMIT-PAYLOAD-SERIALIZATION-DOSSIER-REV1.md` | `b95d6dd23413178ca3fbd09e5bf2fed317f28d63` | `VERIFIED` |
| DEC02 REV2 | `c3dab1a0d0e09602c283f5771eae3097c32b7f26` | `docs/research/DEC02-COMMIT-PAYLOAD-WIRE-FORMAT-DOSSIER-REV2.md` | `499ab7365fa44b89e3c8407ffa0aa59f1fc65ab4` | `VERIFIED` |
| DEC03 | `2f99bb2aa13bbf843bf83428de57d1ea00e1cc90` | `docs/research/DEC03-WITNESS-CONFIRMED-RECORD-DIGEST-MIRROR-DOSSIER.md` | `204757d8f07be297ae2870e48924842b485cfafb` | `VERIFIED` |
| DEC04 REV2 | `e807b96acb0b1a00fefc9071a864aef7c734db1e` | `docs/research/DEC04-PROTOCOL-DECISION-DOSSIER-REV2.md` | `6e89886f8e1b335fa4f34e2fafb86465931c1149` | `VERIFIED` |

### 2.2 规范证据

| 规范 | Blob | 状态 |
|---|---|---|
| R3.2.4 | `178e156903b7eb4b78f0c6ddfc8a7b7c27f0ca93` | `VERIFIED` |
| R3.2.6 | `8d0f644fa6c0ed5ec900e50cafed99adcbb11d93` | `VERIFIED` |
| R3.2.10 | `58085cdc641f083e0e59a9e48dedf85f1a73783b` | `VERIFIED` |
| R3.2.10-R1 | `ec5a82f408652f84f03737cd6f6a6b8e98938736` | `VERIFIED` |

> 以上四份设计输入均处于 `*_READY_FOR_INDEPENDENT_REVIEW`，**不存在正式 `APPROVED` 状态**。本登记所称"冻结"仅指"不再重开核心设计输入"，不指规范已批准。

---

## 3. 整合内容 A — 设计结论冻结表

### 3.1 A1：DEC01 核心决议（不重开）

| # | 冻结项 | 依据 | 本登记处理 |
|---|---|---|---|
| A1-1 | COMMIT payload 采用有序字段序列，每字段出现且仅出现一次 | DEC01 REV1 §5.1 | 保留 |
| A1-2 | 13 个逻辑槽位：12 个业务必需字段 + `revocation_epoch`（业务可选） | DEC01 REV1 §6 | 保留 |
| A1-3 | `revocation_epoch` canonical 物理编码恒存在；业务缺省写 uint64 BE 0；拒绝"缺失 ≡ 0"的第二物理形式 | DEC01 REV1 §5.2 | 保留；需规范修订 |
| A1-4 | 完整 16 字段 JointDecision 作为唯一内嵌对象；不重编码、不拆分签名 | DEC01 REV1 §5.3 | 保留 |
| A1-5 | `joint_decision_digest` 从 JD unsigned bytes 重算，不独立编码权威 digest | DEC01 REV1 §5.4 / §8 | 保留；与 R3.2.4 旧表冲突待勘误 |
| A1-6 | COMMIT/E2 的 `key_id`、`decided_by` 是独立字段实例与一致性守卫，只有比较语义 | DEC01 REV1 §5.2；DEC04 REV2 §4.1 | 保留 |
| A1-7 | 公钥只从 JD 的 Trust Root key ID 解析；COMMIT/E2 的字符串不用于查公钥 | DEC04 REV2 §4.1 | 保留 |
| A1-8 | B6-C 不得越过 R3.2.10-R1 输出 `VALID_COMMIT_PRESENT` | DEC04 REV2 §9–12；R3.2.10-R1 §4 | 保留 |

### 3.2 A2：DEC02 核心决议（不重开）

| # | 冻结项 | 依据 | 本登记处理 |
|---|---|---|---|
| A2-1 | T1：`tag(uint8) ‖ length(uint32 BE) ‖ value`；length 只计 value | DEC02 REV2 §4 / §15 | 保留 |
| A2-2 | tag 1–13 固定分配；tag 0/14–255 未知 fail closed；无第 14 字段 | DEC02 REV2 §5 | 保留 |
| A2-3 | tag 7 = 完整 `jd_full_bytes`；外层 length 直接描述 JD 长度 | DEC02 REV2 §7 | 保留 |
| A2-4 | JD 内部 TLV 与 COMMIT 顶层 TLV 是两个独立编码层级 | DEC02 REV2 §7 | 保留 |
| A2-5 | payload 最大 1,048,383B；JD 最大 1,218B | DEC02 REV2 §8 | 保留 |
| A2-6 | 结构 / 字段编码 / canonical / 语义 / 密码学分层 | DEC02 REV2 §9.1 | 保留 |
| A2-7 | canonical 检查必须在结构与字段编码检查之后；字段编码错误优先于 canonical | DEC02 REV2 §9.1（REV2-R1） | 保留 |
| A2-8 | 四类主错误分类、首错即停、主分类互斥 | DEC02 REV2 §9.2 | 保留 |
| A2-9 | 版本映射缺失时 fail closed；不按 payload 内容猜版本 | DEC02 REV2 §10 | 保留；D-2 进一步收敛 |

### 3.3 A3：DEC03 核心决议（不重开）

| # | 冻结项 | 依据 | 本登记处理 |
|---|---|---|---|
| A3-1 | `WITNESS_ACK.confirmed_record_digest == WitnessReceipt.commit_record_digest == Referenced_COMMIT.record_digest` | DEC03 §6 | 保留 |
| A3-2 | 三者均为 raw 32B，按完整原始字节精确相等 | DEC03 §6.2 | 保留 |
| A3-3 | 外层由 Writer 外层帧签名覆盖；内层字段 9 由 Witness 签名保护 | DEC03 §6.2；R3.2.6 §6.5 | 保留 |
| A3-4 | 镜像比较不构成独立 Witness 证明、第二份确认或新信任根 | DEC03 §9 | 保留 |
| A3-5 | 必须引用当前 ACK 前序已验证前缀内唯一 `ValidatedCommitAnchor`；它不是最终全局 `COMMIT_PRECHECK` | DEC03 §6.2；R3.2.10 §1.2；R3.2.10-R1 §4；R5.1.8 | 保留并按 R5.1.8 收严 |
| A3-6 | 不改变 Receipt v2 的 12 字段结构；字段 9 语义不变 | DEC03 §4 | 保留 |
| A3-7 | 不把外层镜像比较塞入 B6-A；不把 CCJ parser 扩展为 Witness 语义验证器 | DEC03 §10 | 保留 |

**冻结表结论（`PROPOSED`）**：以上 A1/A2/A3 项在本登记中作为固定输入，不重新打开；本登记只处理 D-1、D-2、DEC03 执行顺序、规范修订矩阵与依赖顺序。

---

## 4. 整合内容 B — 关闭 DEC02 D-1

### 4.1 问题定义

`PROPOSED`：D-1 只决定 COMMIT 顶层 `decided_by` / `key_id` 的 **NUL 策略**。不新增 1–128B 独立上限；不把 UTF-8 字节长度与 Unicode 字符数混同；不做任何 Unicode normalization。

`VERIFIED` 既有事实：

- R3.2.4 §4.1.1:141–142 只写 `string` / `string 信任根已知 key`，未明确禁止 NUL，也未给出 128B 上限。
- JD 内部 opaque UTF-8 字段（含 `decider_id`、`actor_key_id`）按 R3.2.6 禁止 NUL。
- DEC04 REV2 §4.1 已固定：`decided_by == JD.decider_id`、`key_id == JD.actor_key_id`，按完整 UTF-8 字节精确比较。
- 因而任何含 NUL 的顶层值都不可能等于无 NUL 的 JD 对应字段。

### 4.2 方案 A 与方案 B

| 维度 | 方案 A：顶层允许 NUL，交给语义绑定拒绝 | 方案 B：顶层 decoder 明确禁止 NUL（推荐） |
|---|---|---|
| 物理解码 | NUL 作为普通字节通过 Layer 1/2 | NUL 在 Layer 2 字段编码阶段拒绝 |
| 语义绑定 | 因 JD 无 NUL，NUL 值必然无法与 JD 相等，Layer 3 拒绝 | 通常不会到达 Layer 3 |
| 合法输入集合 | 最终被接受集合与 B 相同：无 NUL 值 | 最终被接受集合与 A 相同：无 NUL 值 |
| 错误分类 | 物理可解码但语义不匹配 → `PAYLOAD_SEMANTIC` | 字段编码错误 → `PAYLOAD_FIELD_ENCODING` |
| canonical 唯一性 | 不影响已接受输入的 canonical bytes | 不影响已接受输入的 canonical bytes |
| Trust Root validator | 不要求修改；但顶层可暂时接受 Trust Root 也接受的 NUL 字符串 | 不要求修改 Trust Root validator；只约束 COMMIT 顶层 decoder |
| 既有字段语义 | 保持 R3.2.4 字面（未禁止 NUL） | 增加一条 v1 canonical 字符串编码约束；不改变业务语义 |
| 历史数据兼容 | 无已冻结 COMMIT payload；含 NUL 值从未能通过 JD 绑定 | 同左；不需要迁移已合法数据 |
| 失败边界确定性 | 较晚、较笼统 | 较早、更精确、fail closed 更明确 |

### 4.3 推荐与论证（`PROPOSED`，待整合审查批准）

**推荐方案 B**：COMMIT 顶层 `decided_by` / `key_id` 在字段编码阶段明确禁止 NUL 字节；违反返回字段编码类错误（具体错误码仍为 `PROPOSED`）。理由：

1. **无合法通过路径**：最终接受值必须与 JD 字段逐字节相等，而 JD 字段禁止 NUL；因此含 NUL 的顶层值不存在任何合法接受路径。允许它进入后续层只会产生更晚的、语义层的失败。
2. **错误分层一致**：NUL 是字符串编码属性，应在字段编码层拒绝，而不是伪装成语义绑定失败；这与 DEC02 §9.1 的四层职责一致。
3. **canonical 唯一性不受损**：B 不改变任何可接受输入的字节表示；只是提前拒绝本来就不可能被接受的输入。
4. **不修改 Trust Root validator**：B 是 COMMIT decoder 的 canonical 规则，不要求改变 `iam_trust_root_keys.py` 的通用非空字符串检查。
5. **历史兼容负担为零**：`VERIFIED` 当前无 COMMIT payload decoder、无已冻结 payload fixture；含 NUL 的顶层值从来不能与 JD 绑定，故不存在需迁移的合法历史 payload。

**关键限定（不得误读）**：

- 本建议**不是**"因为 JD 禁止 NUL，所以顶层自动继承 JD 规则"。它是独立的 DEC02 canonical 决定，理由是"不存在合法绑定路径"。
- 本建议**不**给 `decided_by`/`key_id` 添加 128B 独立上限；长度上限仍来自 TLV/payload 边界与最终 JD 绑定。
- 本建议**不**改变 `activation_id` 的规则；其 NUL 策略不在 D-1 范围内，仍按其既有 1–128B + 严格 UTF-8 约束处理。若正式审查要求统一顶层 NUL 策略，应另立修订项，不得由本登记扩大解释。
- 本建议**不**执行 Unicode normalization；NUL 检查只针对字节 `0x00`。

`BLOCKED`：在正式规范写入前，D-1 仍不是冻结规范；实现不得以本登记作为已批准依据。

---

## 5. 整合内容 C — 关闭 DEC02 D-2

### 5.1 规范可提取事实

| 事实 | 值 / 规则 | 依据 | 等级 |
|---|---|---|---|
| Frame version | `0x0002` | R3.2.4 §5.5:398 | `VERIFIED` |
| Frame type 1 | COMMIT | R3.2.4 §4.1.1 | `VERIFIED` |
| Frame type 2 | WITNESS_ACK | R3.2.4 §4.1.2 | `VERIFIED` |
| Frame type 3 | SERVING_ADMITTED | R3.2.4 §4.1.3 | `VERIFIED` |
| COMMIT payload schema v1 | T1（tag 1–13，tag 7 = 完整 JD） | DEC02 REV2 §4–§9 | `PROPOSED`（DEC02 候选） |
| `DOMAIN_PAYLOAD` | `49 41 4D 32 2D 50 41 59 4C 4F 41 44 2D 76 31 00` = `IAM2-PAYLOAD-v1\0`，16B | R3.2.4 §5.3:374 | `VERIFIED` |
| 域常量版本规则 | 随 payload 编码版本；升级定义新常量；旧常量仍验证旧帧，双版本并存 | R3.2.4 §5.3:380 | `VERIFIED` |
| 线上可见版本信息 | 仅 frame version + frame type；payload 无版本字段 | DEC02 REV2 §10.1；R3.2.4 §5.5 | `VERIFIED` |

### 5.2 最小 v1 分派表（`(0x0002,2)` 已 `APPROVED`，其余不变）

| Frame version | Frame type | Payload schema | Decoder | DOMAIN_PAYLOAD | 状态 |
|---|---|---|---|---|---|
| `0x0002` | `1` COMMIT | COMMIT payload v1（T1，tag 1–13） | DEC02 REV2 T1 decoder | `IAM2-PAYLOAD-v1\0`（16B） | `PROPOSED`（v1 COMMIT 冻结候选） |
| `0x0002` | `2` WITNESS_ACK | WITNESS_ACK outer payload v1（Envelope v1；允许集合 `{1}`） | 未实现 | `IAM2-WITNESS-ACK-PAYLOAD-v1\0`（28B） | `APPROVED`（`D2-AUTH-001`，`2026-12-07`）；decoder `NOT IMPLEMENTED` |
| `0x0002` | `3` SERVING_ADMITTED | SERVING_ADMITTED payload v1（schema 未在本登记冻结） | `UNSPECIFIED` | `UNSPECIFIED` | `BLOCKED` |
| `0x0002` | `4` ACTIVATION_REVOCATION | 未定义 | `UNSPECIFIED` | `UNSPECIFIED` | `OUT_OF_SCOPE` |
| 其他 | 其他 | — | 拒绝 | — | `BLOCKED`（fail closed） |

**重要边界**：`(0x0002,2)` 的域常量、映射、Envelope v1 与允许版本集合 `{1}` 已由 `D2-AUTH-001` 正式批准（见 `I1.0-D2-FORMAL-PROTOCOL-AUTHORIZATION.md` §7）；该批准**不**覆盖 COMMIT v1 映射、SERVING_ADMITTED、ACTIVATION_REVOCATION。SERVING_ADMITTED 的 payload 物理编码仍未被任何已冻结规范定义，其 `DOMAIN_PAYLOAD` 仍需正式决议，不得替该问题猜测。

### 5.3 扩展规则（`PROPOSED`）

1. 映射键 `(frame version, frame type)` 必须**单射**：同一键不得映射到两个不兼容 payload schema。
2. 因线上没有 payload 内版本字段，不兼容的 COMMIT payload v2 必须使用**新的 frame version**（具体值待正式决议）并定义**新的 `DOMAIN_PAYLOAD`**；不得复用 `0x0002 + type 1` 隐式切换 schema。
3. 旧版本 decoder 与旧域常量验证路径必须保留；新版本不得覆盖旧版本的字节语义。
4. 映射缺失或未知键 → fail closed；不得从 payload 内容、长度或字段形态猜测版本。
5. `DOMAIN_PAYLOAD` 不是线上第三个版本标识，不得写入 payload 或帧头。
6. 逐版本映射表由正式规范维护；本登记固定 COMMIT v1 候选与 `(0x0002,2)` 的 `D2-AUTH-001` 批准结果，不冻结其他行。

### 5.4 D-2 关闭结论（`(0x0002,2)` 部分已关闭）

- COMMIT v1 可冻结为：`(0x0002, 1) → T1 decoder + IAM2-PAYLOAD-v1\0`（仍 `PROPOSED`，未连带批准）。
- **`D2-AUTH-001`（`v1`，`2026-12-07`）已正式批准**：`(0x0002, 2) → WITNESS_ACK Envelope v1 + IAM2-WITNESS-ACK-PAYLOAD-v1\0`（28B），允许 envelope 版本集合 `{1}`，未知版本 fail closed。
- SERVING_ADMITTED 仍为 `BLOCKED`；ACTIVATION_REVOCATION 为 `OUT_OF_SCOPE`。
- 不兼容升级必须新 frame version + 新域常量 + 保留旧路径。

**`D2-AUTH-001` 状态边界（不得混淆）**：

| 对象 | 状态 |
|---|---|
| WITNESS_ACK 协议授权（四项） | `APPROVED` |
| WITNESS_ACK decoder | `NOT IMPLEMENTED` |
| Counter persistence / recovery | `NOT IMPLEMENTED` |
| End-to-end golden verification | `NOT IMPLEMENTED` |
| Pipeline final VALID | `NOT ESTABLISHED` |
| Web / Backend / Agent / IAM / ZKP production integration | `NOT INTEGRATED` |

---

## 6. 整合内容 D — DEC03 验证顺序与 counter 状态更新

### 6.1 D1：无状态验证（不得写状态）

`PROPOSED` 固定顺序；任一步失败立即返回，不进入后续步骤，不写任何 counter 状态：

1. CCJ 帧结构、长度、摘要链、prev 链、sequence 连续性。
2. Writer 外层帧签名验证。
3. Witness Receipt 严格解析：提取 12 字段、Witness 身份、`witness_key_id`、counter、签名原文与字段 9；**本步骤只做解析与字段提取，不宣称 Witness 内层签名验证成功**。
4. Witness 身份绑定、`witness_key_id`、Trust Root 查询、密钥用途、有效期与撤销状态检查，并**确定唯一可信验签公钥**。
5. 使用第 4 步确定的唯一可信公钥验证 Witness 内层签名。
6. 内层字段 9 与当前 WITNESS_ACK 前序已验证前缀中的唯一 `ValidatedCommitAnchor.record_digest` 比较；**不得使用 raw candidate、结构可识别但未验证的 COMMIT、未来 COMMIT 或歧义锚点**。该锚点是逐帧内部事实，不是最终全局 `COMMIT_PRECHECK`。
7. 外层 `confirmed_record_digest` 与内层字段 9 比较。
8. 外层 `external_witness_id` 与内层字段 3 比较。
9. 外层 `witness_counter` 与内层字段 8 比较。

顺序约束（`PROPOSED`）：

- 第 3 步产出的身份与 `witness_key_id` 只作为**不可信 Trust Root 检索输入**；它们尚未被信任。第 4 步确定唯一可信公钥、第 5 步验签成功之后，第 6–9 步才可使用这些字段。
- 第 4 步必须失败关闭：Trust Root 查询不唯一、密钥用途不符、过期、撤销或状态未知时，不得进入第 5 步。
- 第 6 步依赖当前 ACK 前序已验证前缀中的唯一 `ValidatedCommitAnchor`；候选清点、帧存在、结构可识别或未验证 COMMIT 均不足以进入本步，且该锚点不是最终全局 `COMMIT_PRECHECK`。
- 第 1–9 步全部成功、且阶段一所有适用检查完成之前，不得进入 §6.2 的 counter 裁决，不得写任何持久状态。

`PROPOSED` 输出：一个不可变的 `VerifiedWitnessAckCandidate`（至少含 `witness_id`、内层 counter `C`、Receipt 字节摘要、COMMIT `record_digest`、帧摘要）。此阶段**不**更新 `M(witness_id)`，不写 SQLite，不把帧加入 `witnesses`。

### 6.2 D2：有状态 counter 裁决

只有 §6.1 全部 9 步成功后，才允许使用**内层已验签** counter 执行：

| 情形 | 裁决 | 状态动作 |
|---|---|---|
| `C > M(witness_id)` | `ADVANCE` | 允许推进 |
| `C == M` 且 Receipt 字节逐字节相同、绑定同一 COMMIT | `EXACT_DUPLICATE` | 幂等；不推进、不重复计数 |
| `C == M` 但 Receipt 内容/绑定不同 | `CONFLICT` | fail closed |
| `C < M` | `REPLAY / REGRESSION` | fail closed |

外层 counter 只用于第 9 步镜像一致性；**绝不**作为单调性依据。

### 6.3 D3：事务化状态提交方案（`PROPOSED`）

采用"**无状态 Phase 1 + 短事务 Phase 2**"。先明确两个不同状态对象：

- **Witness 发行端 counter**：按 `witness_id` 全局单调，跨 activation 不重置；分配/预留持久化成功后才签发；允许空洞，禁止回退/重复；实现仍为 `TODO/DEPLOY-UNKNOWN`。
- **验证端 `M(witness_id)`**：当前已验证接受前缀中内层已验签 Receipt 的最大 counter；不是 Witness 发行端计数器；可从完整验证通过的 CCJ 前缀重建；与接受记录在同一事务更新。

不得把验证端缓存成功描述为发行端持久化已完成。

**Phase 1（纯验证）**：执行 §6.1 全部 9 步，构造候选事实；任何失败不触碰状态。本阶段不更新 `M(witness_id)`、不写 SQLite、不把帧加入 `witnesses`。

**Phase 2（事务提交）**：

1. 开启按 `witness_id` 串行化的事务（行锁 / `BEGIN IMMEDIATE` / 等价的单写者约束）。
2. 在事务内**重新读取** `M(witness_id)` 与重复索引，因为 Phase 1 之后状态可能已变化。
3. 在事务内按 §6.2 重新裁决。
4. 若 `ADVANCE`：同一事务内写入新 counter 与"接受该 WITNESS_ACK"记录，然后提交。
5. 若 `EXACT_DUPLICATE`：不写 counter、不重复计数；返回既有接受结果。
6. 若 `CONFLICT` / `REPLAY`：回滚，fail closed。
7. 提交失败：fail closed；不得静默接受，不得留下"counter 已更新但帧未接受"或反向的部分状态。

**并发要求（`PROPOSED`）**：

- 每 `witness_id` 串行化；不同 Witness 可并行。
- 推荐唯一约束：`(witness_id, witness_counter)` 与 `(witness_id, receipt_digest)`，以数据库约束兜底并发竞争。
- 并发冲突时只能在事务内重新裁决；不得静默合并、不得后写覆盖先写。
- 若采用乐观并发，必须以 compare-and-swap 更新 `M(witness_id)`；失败则重读或 fail closed。

**持久化与恢复要求（`PROPOSED` / `TODO`）**：

- counter 状态必须在"接受"对外可见前持久化；崩溃后不得回退到旧 counter。
- 重启时从持久状态重建 `M(witness_id)`；状态未知时 fail closed。
- 精确重复必须幂等；不得因重放而重复推进。
- 持久化/崩溃恢复仍需真实实现与故障注入测试；本登记不宣称已实现。

### 6.4 不可违反的约束

- 不得在 §6.1 第 1–9 步任一检查（含第 7–9 步外层镜像比较）之前更新 counter。
- 不得在全部无状态检查通过之前更新 counter。
- 不得在整个 WITNESS_ACK 验证成功之前更新 counter。
- counter 更新与接受状态变更必须同一事务提交。
- 持久化失败不得静默接受。
- 精确重复不得推进状态。
- 设计描述不等于实现；counter 持久化为 `TODO` / `DEPLOY-UNKNOWN`。

---

## 7. 整合内容 E — 规范章节修改矩阵

> 本矩阵记录前序登记建议到 R5.1.8 正式规范写入的映射。状态列中的 `PROPOSED` 表示**前序登记建议**，正式写入状态见 §12；`BLOCKED` 表示仍需正式决议，`TODO` 表示实现未开始。矩阵不代表任何项已 `APPROVED`。

| 文件 | 章节 | 现有问题 | 采用的已固定决议 | 需要替换/新增的规范语句 | 上下游依赖 | 阻塞实现 | 状态 |
|---|---|---|---|---|---|---|---|
| R3.2.4 | §4.1.1 COMMIT 字段表 | `joint_decision_digest` 仍为必需 raw32 物理字段；`revocation_epoch` 可选与唯一 canonical 冲突；顶层字符串 NUL 未定 | DEC01 D2；DEC01-B；D-1 方案 B | 删除独立 digest 物理字段，改为完整 `joint_decision`；`revocation_epoch` 始终编码、缺省 0；`decided_by`/`key_id` 禁 NUL；保留其他字段与禁止字段 | DEC01/DEC02；D-1 审查 | 是 | `PROPOSED`（D-1 部分待批准） |
| R3.2.4 | §4.1.2 WITNESS_ACK 外层字段/签名主体 | `confirmed_record_digest` 镜像未显式；"签名主体=见证服务"与 Writer 外层签名歧义 | DEC03 A3-1/A3-3 | 明确外层字段由 Writer 帧签名覆盖；新增 `confirmed_record_digest == 内层字段 9`；保留内层 Witness 签名独立 | DEC03；WITNESS_ACK schema | 是 | `PROPOSED` |
| R3.2.4 | §4.3.1 COMMIT 验证 | step 7 让 digest 用决定者公钥验签，与 digest 非签名对象冲突 | DEC01/DEC04 | 删除"对 digest 验签"；改为完整 JD 双验签 + 重算 digest 比较；保留其余步骤 | DEC01/DEC04；B6-B | 是 | `PROPOSED` |
| R3.2.4 | §4.3.2 WITNESS_ACK 验证 | 只要求外层命中某 COMMIT；未要求与内层字段 9 相等；未强调唯一最终有效 COMMIT | DEC03 A3-1/A3-5；R3.2.10-R1 | 增加第 7 步镜像比较；明确仅引用最终 `VALID_COMMIT_PRESENT` 且唯一的 COMMIT；保留悬空/乱序错误 | DEC03；R3.2.10-R1 | 是 | `PROPOSED` |
| R3.2.4 | §5.3 域常量/版本规则 | 只有域常量规则，无逐版本映射表 | DEC02-G；D-2 | 增加 v1 映射行；映射键单射；新不兼容版本须新 frame version + 新域常量；旧路径保留；缺失 fail closed | D-2 审查；DEC02 | 是 | `APPROVED`（仅 `(0x0002,2)`，`D2-AUTH-001`）；COMMIT 行 `PROPOSED`，其余 `BLOCKED` |
| R3.2.4 | §12.2 / §12.3 槽位与计数 | E3 仍列 `joint_decision_digest`；与 R3.2.6 §11.2 的 `joint_decision` 槽位不一致 | DEC01 D2；DEC04 | E3 槽位改为 `joint_decision`；保留 `confirmed_record_digest` 镜像槽；保持 8/27/33 计数口径并同步说明 | DEC01/DEC04；规范计数勘误 | 是（计数口径） | `PROPOSED` / `BLOCKED` |
| R3.2.6 | §6.3 counter 单调性与持久化 | 持久化为 `TODO`/`DEPLOY-UNKNOWN`；未定义事务边界 | DEC03 D2/D3 | 增加"无状态通过后才裁决"；增加事务/唯一约束/幂等重复/持久化失败 fail closed 要求 | DEC03；持久化实现 | 是 | `PROPOSED` + `TODO` |
| R3.2.6 | §6.5 Writer 外层帧签名/payload | 原则要求镜像相等，但未显式列出 `confirmed_record_digest` | DEC03 | 外层镜像清单加入 `confirmed_record_digest`；明确 Writer 签名覆盖、Witness 签名不覆盖外层字段 | DEC03 | 是 | `PROPOSED` |
| R3.2.6 | §6.6 恢复验签顺序 | 规格现状第 6 步只列 `external_witness_id`/`witness_counter`；未规定"先解析可信公钥、再验签"；counter 状态步骤与镜像步骤边界不够明确 | DEC03 D1/D2/D3；本次评审修正 | 增加 `confirmed_record_digest` 镜像；明确 1–9 无状态顺序、验签前先确定唯一可信公钥、之后才 counter 裁决与事务提交 | DEC03 | 是 | `PROPOSED` |
| R3.2.6 | §11.1 / §11.2 持久化字段 | 外层 counter 镜像已说明，但 `confirmed_record_digest` 的镜像性质可更明确 | DEC04；DEC03 | 明确 `confirmed_record_digest` 是镜像槽位，不是第二份 Witness 确认；计数不变 | DEC03/DEC04 | 否（文字澄清） | `PROPOSED` |
| R3.2.10 | §1.2 / §3.1 有效 COMMIT 与 PRECHECK | 需明确 WITNESS_ACK 只能依赖最终有效 COMMIT | DEC03 A3-5；R3.2.10-R1 | 增加"WITNESS_ACK 引用必须满足最终 `VALID_COMMIT_PRESENT`；候选清点不满足" | R3.2.10-R1；DEC03 | 是 | `PROPOSED` |
| R3.2.10 | §3.4 真值向量 | 缺少 WITNESS_ACK 悬空/歧义/未来引用的向量 | DEC03 §8 | 增加 witness 引用失败向量；保持既有七向量不变 | DEC03 | 否（测试设计） | `PROPOSED` |
| R3.2.10-R1 | §2 / §4 候选与最终有效性 | 候选扫描不得提前输出最终有效性；需与 WITNESS_ACK 依赖显式挂钩 | R3.2.10-R1；DEC01 A1-8；DEC03 | 明确 B6-C/候选扫描输出不是 `VALID_COMMIT_PRESENT`；WITNESS_ACK 依赖最终八项条件 | B6-C；DEC03 | 是 | `PROPOSED` |
| R3.2.4 | §4.2 / §4.3.1 COMMIT 单体验证边界 | 单次循环把 COMMIT 与依赖记录混验，`validate_commit_frame` 内做跨帧 digest 比较 | R5.1.8.1 审查修正 | Stage B 单体验证只产生 `CommitValidationFact`，不读取 WITNESS_ACK/SERVING_ADMITTED/其他 COMMIT；跨帧绑定下移 Stage E | DEC03；R3.2.10-R1 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.4 | §4.2 / §4.3.4 索引建立时机与 COMMIT 全局检查 | `ValidatedCommitIndex` 早于 COMMIT 全局单调/冲突检查建立 | R5.1.8.1 审查修正 | 新增 Stage C `validate_commit_globals`；索引只在 Stage A–C 全过后由 Stage D 建立；最终 precheck 在 Stage F | R3.2.10 / R3.2.10-R1 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.4 / R3.2.6 | §18.2 / §17.2 撤销时间语义 | COMMIT 单帧、全局结构、历史锚点、当前最终状态的时间边界未显式分开 | R5.1.8.2 审查修正 | 四类判断输入/输出/禁止事项分离；当前撤销不追溯改写历史前缀；`HIST-KEY-TIME` 标为规范缺口 | R3.2.10 §4.6 / R3.2.10-R1 §4.1 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.10 / R3.2.10-R1 | §3.4 / §6.1 C-V23 与 C-V27–C-V37 | C-V23 把多个前序 COMMIT 直接等同于歧义；缺少撤销时间语义向量 | R5.1.8.2 审查修正 | C-V23 改为“应用全部规则后仍无法唯一确定”；新增 C-V27–C-V37，二者编号/数量/预期一致 | R3.2.4 §18.2 | 否（测试设计） | `NORMATIVE_REVISED`（待审） |
| R3.2.4 | §18.3 / §4.2 / §4.3.4 历史前缀隔离 | Stage C 单一全日志布尔值可能让后续冲突污染较早历史前缀 | R5.1.8.3 审查修正 | Stage C 输出逐位置 `CommitPrefixFact`；Stage D 建立 Prefix-Aware Index；Stage F 独立检查完整日志；历史 ACCEPT 不等于完整日志 ACCEPT | R3.2.6 §6.6 / R3.2.10 §4.7 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.6 / R3.2.10 / R3.2.10-R1 | selector 边界与 C-V34 | 锚点选择与未验签 Receipt 字段的依赖未冻结；C-V34 被描述为正常日志歧义 | R5.1.8.3 审查修正 | selector 只输入前缀索引与依赖记录 sequence；预选不等于接受；C-V34 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；新增 C-V38–C-V45 | R3.2.4 §18.3 | 否（测试设计） | `NORMATIVE_REVISED`（待审） |
| R3.2.4 | §4.2 / §4.3.1 / §18.4 Stage B outcome 模型 | 单帧验证失败直接抛 `RR(code)`，提前终止恢复并丢弃早期前缀事实 | R5.1.8.4 审查修正 | 逐帧产出 `CommitValidationOutcome`（VALID / INVALID / UNKNOWN）；确定错误不伪装 UNKNOWN；单帧失败不抛全局异常、不丢弃已有事实 | R3.2.10 §4.7.4 / R3.2.10-R1 §4.3 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.4 | §4.3.4 / §18.4 Stage C 错误传播 | 前缀状态未区分单帧失败，后续 VALID 可能清除既有错误 | R5.1.8.4 审查修正 | 逐位置 `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 单调不改善；错误来源保留源 sequence 与原始错误类别；后续 VALID 不清除；不静默删除 INVALID COMMIT | R3.2.6 §17.4 / R3.2.10 §4.7.4 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.4 | §4.2 / §18.4 Stage D 索引与 Stage E/F 分离 | 索引未保存候选资格；历史 ACCEPT 可能被误用为完整日志 ACCEPT | R5.1.8.4 审查修正 | 索引 entry 保存 outcome、sequence、前缀状态、错误来源与候选资格；仅 VALID + PREFIX_VALID + 满足规则可入候选；Stage F 独立拒绝含适用 INVALID COMMIT 的完整日志 | R3.2.10-R1 §4.3 | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.4 / R3.2.6 | selector 错误分类闭合与 C-V34/C-V45 | 多锚点被统一归类为普通 `COMMIT_ANCHOR_AMBIGUOUS`；索引损坏与合法歧义混淆 | R5.1.8.4 审查修正 | selector 先查索引内部不变量，破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`AMBIGUOUS` 仅限索引合法且规则穷尽；C-V34/C-V45/C-V49–C-V51 分类一致；WITNESS_ACK 与 SERVING_ADMITTED 路径同步 | DEC03 九步（不变） | 否（规范分类） | `NORMATIVE_REVISED`（待审） |
| R3.2.10 / R3.2.10-R1 | §3.4 / §6 C-V46–C-V52 | 缺少单帧失败隔离与索引不变量闭合向量 | R5.1.8.4 审查修正 | 新增 C-V46–C-V52，两文件同编号、同预期；C-V1–C-V45 编号与语义保留；C-V52 如合法日志不可构造则如实标防御性测试 | R3.2.4 §18.4 | 否（测试设计） | `NORMATIVE_REVISED`（待审） |
| R3.2.4 / R3.2.6 | §18.3.3 / §18.4.6 / §17.5 `PREFIX_INVALID` selector → Stage E 传播 | Stage C 已产生 `PREFIX_INVALID`、Stage D 已保留事实，但 selector 返回模型与 Stage E 调用伪代码未显式传播该状态 | R5.1.8.5 审查修正 | `AnchorSelection` 增加 `prefix_status` / `prefix_error_sources` / `invariant_violation` / `unknown` / `unknown_code` / `status` / `anchor`；selector 冻结七级优先级；Stage E 伪代码显式分支；新增 `COMMIT_PREFIX_INVALID`；`PREFIX_INVALID must never fall back to an earlier VALID COMMIT` | R3.2.10 §4.7.5 / R3.2.10-R1 §4.4 / DEC03 九步（不变） | 是 | `NORMATIVE_REVISED`（待审） |
| R3.2.10 / R3.2.10-R1 | §3.4 / §6 C-V47 细化与错误码 | C-V47 只写 `PREFIX_INVALID` 状态名，未断言 selector 结果、Stage E 错误码与不回退约束 | R5.1.8.5 审查修正 | C-V47 精确断言 selector `prefix_status = PREFIX_INVALID` + `prefix_error_sources`、Stage E `COMMIT_PREFIX_INVALID`、源 `C2` 错误保留、不回退 `C1`、完整日志 REJECT；C-V46 / C-V48–C-V52 与 C-V1–C-V46 语义不变 | R3.2.4 §18.4.6 | 否（测试设计） | `NORMATIVE_REVISED`（待审） |

**矩阵结论（`PROPOSED` / `NORMATIVE_REVISED`）**：正式规范修订至少覆盖上表 24 行；原 15 行语义不变，R5.1.8.2 新增两行（时间语义与向量），R5.1.8.3 新增两行（前缀隔离、selector 与 C-V34），R5.1.8.4 新增五行（Stage B outcome、Stage C 传播、Stage D/E/F、selector 错误分类、C-V46–C-V52），R5.1.8.5 新增两行（`PREFIX_INVALID` selector → Stage E 传播、C-V47 细化与错误码）。其中 R3.2.4 §4.1.1、§4.2、§4.3.1、§4.3.2、§4.3.4、§5.3、§12.2/§12.3 与 R3.2.6 §6.3/§6.5/§6.6 是 WITNESS_ACK 与 COMMIT decoder 的前置阻塞项。矩阵行数变化不改变既有 8/27/33 与 27/33/61 字段槽位计数口径。

---

## 8. 整合内容 F — 后续执行顺序与依赖 DAG

### 8.1 依赖 DAG（`PROPOSED`）

```text
[1] 本整合登记独立审查通过
        │
        ▼
[2] 正式规范修订（仅上表文件/章节）
        │
        ▼
[3] 规范修订独立审查 + 冻结
        │
        ├──────────────────────────────┐
        ▼                              ▼
[4] COMMIT payload decoder / B6-C    [6] WITNESS_ACK 外层 payload decoder
        │                              │
        ▼                              │
[5] 最终 COMMIT 有效性与               │
    R3.2.10-R1 集成                    │
        │                              │
        └──────────────┬───────────────┘
                       ▼
              [7] 三方 digest 镜像集成
                       │
                       ▼
              [8] counter 状态持久化与恢复测试
                       │
                       ▼
              [9] 真实 WITNESS_ACK 端到端 fixture 与故障注入
```

依赖说明：

- R5.1.8.2 的时间语义修正、R5.1.8.3 的前缀隔离 / selector 契约、R5.1.8.4 的单帧失败隔离 / 索引不变量错误分类闭合与 R5.1.8.5 的 `PREFIX_INVALID` selector → Stage E 传播闭合仍属于 [3] 之前的规范收敛工作；只有其独立审查通过后，[4]–[9] 才获得稳定的 Stage B/C/E/F 边界、历史前缀/完整日志分离、锚点选择规则、前缀错误传播与错误分类。本轮不推进 [4]–[9]。
- [4] 仅依赖 [3]；B6-C 只做 Stage B COMMIT 单体语义验证，输出 `CommitValidationOutcome`（VALID 持有 `CommitValidationFact`，失败持有确定错误码与源 sequence），不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT，不输出最终配置层有效性。
- [5] 依赖 [4] 与 [3]；负责 Stage C 逐位置前缀全局检查、Stage D Prefix-Aware Index、Stage E 依赖绑定与 Stage F 完整日志最终判定；selector 只输入前缀索引与依赖记录 sequence；最终 `VALID_COMMIT_PRESENT` 仍由 R3.2.10-R1 的八项条件给出。
- [6] 依赖 [3] 中 WITNESS_ACK schema 的正式冻结；其物理编码当前 `BLOCKED`，不得提前实现。
- [7] 依赖 [6]、[5] 与现有 B6-A/B3/B5/Writer verifier；不重写密码学模块。
- [8] 依赖 [7]；counter 持久化与恢复测试必须真实执行，不能以设计描述替代。
- [9] 依赖 [8]；真实 E2E 与故障注入是最终证据，不是本阶段交付。

### 8.2 职责边界

| 组件 | 职责 | 不负责 |
|---|---|---|
| COMMIT payload decoder / B6-C | 解析 T1、完整 JD、COMMIT 单体语义绑定，输出 `CommitValidationOutcome`（VALID 持有 `CommitValidationFact`） | 不读取 WITNESS_ACK / SERVING_ADMITTED / 其他 COMMIT；不做跨 COMMIT 全局检查；不输出最终 `VALID_COMMIT_PRESENT`；不解析 WITNESS_ACK |
| 最终 COMMIT 有效性集成 | R3.2.10-R1 候选清点 + Stage C 全局检查 + Stage D 索引 + Stage E 依赖绑定 + Stage F 最终八项条件 | 不重做 B6-C 单体语义 |
| WITNESS_ACK 外层 decoder | 解析外层字段与 Receipt 原文字节 | 不重做 B3/B5/B6-A；不重做 Writer 验签 |
| 三方镜像集成 | 外层 = 内层字段 9 = COMMIT `record_digest` | 不新增信任根；不替代 COMMIT 验证 |
| counter 状态层 | 事务化推进/重复/冲突/重放裁决 | 不重新验签；不改写内层 counter |

### 8.3 明确禁止的推进方式

- 不得因为 D-1/D-2 已形成建议，就宣称正式规范已冻结（D-2 的 `(0x0002,2)` 四项已正式批准，但 decoder 实现与其余行仍未冻结）。
- 不得在本阶段启动 B6-C 或 WITNESS_ACK decoder。
- 不得把 COMMIT decoder 与 WITNESS_ACK decoder 合并为同一职责。
- 不得用候选清点结果替代最终 COMMIT 有效性。
- 不得以设计描述替代 counter 持久化与故障测试。

---

## 9. 状态汇总

| 项目 | 状态 | 说明 |
|---|---|---|
| Phase 0 门禁 | `VERIFIED` / `REPORTED` | 十项全部通过 |
| DEC01 / DEC02 / DEC03 / DEC04 输入 | `VERIFIED` | 文件与 blob 精确匹配；均为 `READY_FOR_INDEPENDENT_REVIEW`，非 `APPROVED` |
| A1/A2/A3 冻结表 | `PROPOSED`（不重开） | 作为本登记固定输入 |
| D-1 方案 B | `PROPOSED` | 推荐；待整合审查批准 |
| D-2 COMMIT v1 行 | `PROPOSED` | 冻结候选 |
| D-2 WITNESS_ACK 行 | `APPROVED`（`D2-AUTH-001`） | 四项：28B 域常量、`(0x0002,2)` 映射、Envelope v1、版本集合 `{1}`；decoder 未实现 |
| D-2 SERVING_ADMITTED 行 | `BLOCKED` | schema/domain 未定义 |
| DEC03 无状态顺序 | `PROPOSED` | 9 步；第 4 步确定唯一可信公钥，第 5 步才验签 |
| DEC03 counter 事务方案 | `PROPOSED` + `TODO` | 实现与故障测试未开始 |
| 规范章节修改矩阵 | `NORMATIVE_REVISED`（待审）/ `BLOCKED` | 15 行建议已写入五份允许文件；WITNESS_ACK 外层物理编码仍 BLOCKED |
| COMMIT 单体验证边界 | `NORMATIVE_REVISED`（待审） | Stage B 只产生 `CommitValidationFact`，不读取跨帧对象；跨帧绑定下移 Stage E |
| 索引与最终判定时机 | `NORMATIVE_REVISED`（待审） | Stage C 全局检查 → Stage D `ValidatedCommitIndex` → Stage F 最终 `COMMIT_PRECHECK`；不提前输出 |
| R5.1.8.2 撤销时间语义 | `NORMATIVE_REVISED`（待审） | 四类判断边界已同步；最小非追溯候选定义待确认；`HIST-KEY-TIME` 仍为规范缺口 |
| R5.1.8.2 锚点歧义与向量 | `NORMATIVE_REVISED`（待审） | C-V23 修正；C-V27–C-V37 在 R3.2.10 与 R3.2.10-R1 编号/数量/预期一致 |
| R5.1.8.3 前缀隔离与 selector | `NORMATIVE_REVISED`（待审） | Stage C 逐位置前缀事实；Stage D Prefix-Aware Index；selector 不读 Receipt 未验签字段；C-V34 重分类；C-V38–C-V45 跨文件一致 |
| R5.1.8.4 单帧失败隔离 | `NORMATIVE_REVISED`（待审） | `CommitValidationOutcome` 三值模型；Stage C 错误传播与来源保留；Stage D 候选资格；Stage E/F 历史与完整日志分离；C-V46–C-V48 跨文件一致 |
| R5.1.8.4 索引不变量错误分类 | `NORMATIVE_REVISED`（待审） | selector 先查内部不变量；C-V34/C-V45/C-V49–C-V51 同为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；C-V52 仅限合法索引规则穷尽 |
| R5.1.8.5 PREFIX_INVALID 传播闭合 | `NORMATIVE_REVISED`（待审） | `AnchorSelection` 含 `prefix_status` / `prefix_error_sources`；selector 冻结七级优先级；Stage E 显式分支；新增 `COMMIT_PREFIX_INVALID`；两路径统一 fail closed；不回退更早 VALID COMMIT |
| R5.1.8.5 C-V47 细化 | `NORMATIVE_REVISED`（待审） | selector `PREFIX_INVALID` + Stage E `COMMIT_PREFIX_INVALID` + 源错误 + 不回退 C1 + 完整日志 REJECT；C-V46 / C-V48–C-V52 语义不变 |
| B6-C / WITNESS_ACK 实现 | `TODO` / `BLOCKED` | 本阶段不启动 |
| 正式规范 APPROVED | **无** | 本登记不作任何批准 |

---

## 10. 自检清单

```text
[REPORTED] 基线：本轮 parent=80b9cef2...、tree=6f9bfea1...、被修正 blob=18e3319c... 精确匹配；未更换基线。
[REPORTED] 输入：DEC01 REV1 b95d6dd...、DEC02 REV2 499ab736...、DEC03 204757d...、DEC04 REV2 6e89886... 全部匹配。
[REPORTED] 规范：R3.2.4 178e1569...、R3.2.6 8d0f644f...、R3.2.10 58085cdc...、R3.2.10-R1 ec5a82f4... 全部匹配。
[REPORTED] R5.1.8 文件范围：仅修改 R3.2.4/R3.2.6/R3.2.10/R3.2.10-R1/本登记册五份允许文件；未修改 DEC01–04、R3.2.9、src、tests、fixtures。
[REPORTED] D-1：比较 A/B 六个维度；推荐 B；未添加 128B 上限；未做 Unicode normalization；未扩大到 activation_id。
[REPORTED] D-2：只冻结 COMMIT v1 候选；WITNESS_ACK/SERVING_ADMITTED 标 UNSPECIFIED/BLOCKED；域常量不是线上字段。
[REPORTED] DEC03：无状态 9 步（可信公钥解析先于内层验签）与有状态 counter 裁决分离；事务化提交；9 步全部成功前不更新 counter；持久化失败 fail closed。
[REPORTED] 规范矩阵：15 行建议已正式写入五份允许文件；规范修订仍待独立审查，未标 APPROVED。
[REPORTED] 顺序修正：第 3 步仅解析/提取且身份/key ID 为不可信检索输入，第 4 步确定唯一可信公钥，第 5 步才做 Witness 内层验签；第 6 步只接受当前 ACK 前序唯一 `ValidatedCommitAnchor`，不是最终全局 `COMMIT_PRECHECK`。
[REPORTED] counter：§6.1 全部 9 步且阶段一全量检查成功之后才进入 §6.2 裁决；发行端 counter 与验证端 `M(witness_id)` 明确分离；§6.4 引用已由 1–8 改为 1–9。
[REPORTED] R5.1.8 基线：parent=eb6238a5...、tree=bd942740...；四份规范与四份输入 blob 逐一匹配；原分支/原 worktree 未触碰。
[REPORTED] WITNESS_ACK：外层 TLV tag/顺序/长度前缀/schema/domain 仍 `UNSPECIFIED/BLOCKED`，未启动 type 2 decoder。
[REPORTED] 依赖 DAG：9 个阶段；COMMIT decoder 与 WITNESS_ACK decoder 职责分离。
[REPORTED] R5.1.8.1 基线：parent=d6556ace...、tree=09350d11...；五份允许文件与 DEC01–04、只读源码 blob 逐一匹配；原 R5.1.8 worktree 未触碰。
[REPORTED] 修正 A：`validate_commit_frame` 只做单帧可独立验证，成功返回 `CommitValidationFact`（R5.1.8.4 起由 `CommitValidationOutcome` 承载）；不读取/比较 WITNESS_ACK、SERVING_ADMITTED 或其他 COMMIT；跨帧绑定全部在 Stage E。
[REPORTED] 修正 B：Stage C COMMIT 全局检查先于 Stage D `ValidatedCommitIndex`；Stage E 锚点不等同最终判定；最终 `COMMIT_PRECHECK` 在 Stage F 产出。
[REPORTED] R5.1.8.2 基线：parent=a58fa01e...、tree=36791677...；完整 Phase 0 重新执行；新目标分支/worktree 与远端同名分支均无冲突；`-04` 分支/worktree 保留不触碰。
[REPORTED] R5.1.8.2 修正 A：Stage B/C/E/F 四类时间语义与 `ValidatedCommitIndex` 内容边界已写入五份允许文件；撤销非追溯候选定义待确认，`HIST-KEY-TIME` 仍标缺口。
[REPORTED] R5.1.8.2 修正 B：C-V23 不再把多个前序 COMMIT 直接等同歧义；C-V27–C-V37 已在 R3.2.10 与 R3.2.10-R1 同步。
[REPORTED] R5.1.8.3 基线：parent=0288eb9...、tree=f5f66095...；完整 Phase 0 重新执行；新目标本地/远端/worktree 路径均无冲突；历史 dirty worktree 与 `-04` 均未触碰。
[REPORTED] R5.1.8.3 修正 A：Stage C 逐位置 `CommitPrefixFact`、Stage D Prefix-Aware Index、Stage E 只查 D 之前前缀、Stage F 完整日志最终检查；历史 ACCEPT 不等于完整日志 ACCEPT。
[REPORTED] R5.1.8.3 修正 B：selector 只输入前缀索引与依赖记录 sequence；Receipt 未验签字段不参与选择；预选不等于接受；DEC03 九步不变。
[REPORTED] R5.1.8.3 修正 C：C-V34 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；C-V38–C-V45 在 R3.2.10 与 R3.2.10-R1 同编号/数量/预期；C-V1–C-V37 保留。
[REPORTED] R5.1.8.4 基线：parent=bbe0cff4...、tree=26fa344e...；完整 Phase 0 重新执行；主仓对象库不完整，parent 在权威发布仓校验通过；目标本地/远端/worktree 路径均无冲突；历史 dirty worktree 与 `-04` 均未触碰。
[REPORTED] R5.1.8.4 修正 A：Stage B 三值 `CommitValidationOutcome`；单帧失败不抛全局异常、不丢弃早期事实；Stage C 逐位置传播并保留错误来源；Stage D 限制候选资格；Stage E/F 历史与完整日志分离；`C1 -> W1 -> C2(invalid)` 为 W1 ACCEPT / 完整日志 REJECT。
[REPORTED] R5.1.8.4 修正 B：selector 先查索引内部不变量；C-V34/C-V45/C-V49–C-V51 同为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；C-V52 仅限合法索引规则穷尽；WITNESS_ACK 与 SERVING_ADMITTED 路径同步。
[REPORTED] R5.1.8.4 向量：C-V46–C-V52 在 R3.2.10 与 R3.2.10-R1 同编号/数量/预期；C-V1–C-V45 编号与语义保留；C-V52 不可构造时如实标为防御性 selector 测试。
[REPORTED] R5.1.8.5 基线：parent=92b69b9b...、tree=8cca62b5...；完整 Phase 0 重新执行；主仓对象库不完整，parent 在权威发布仓校验通过；目标本地/远端/worktree 路径均无冲突；历史 dirty worktree 与 `-04` 均未触碰。
[REPORTED] R5.1.8.5 传播闭合：`AnchorSelection` 含 `prefix_status` / `prefix_error_sources`；selector 冻结七级优先级；Stage E 显式分支；新增 `COMMIT_PREFIX_INVALID`；`PREFIX_INVALID` 不回退更早 VALID COMMIT；WITNESS_ACK 与 SERVING_ADMITTED 两路径统一 fail closed。
[REPORTED] R5.1.8.5 向量：只细化 C-V47（selector `PREFIX_INVALID` + Stage E `COMMIT_PREFIX_INVALID` + 源错误 + 不回退 C1 + 完整日志 REJECT）；C-V46 / C-V48–C-V52 与 C-V1–C-V46 语义不变。
[REPORTED] 标注：PROPOSED/BLOCKED/TODO/VERIFIED 全程区分；无任何项标为 APPROVED。
```

---

## 11. 最终状态

```text
R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW
```

该状态仅表示 R5.1.8.5 的 `PREFIX_INVALID` selector → Stage E 传播闭合、selector 冻结优先级、`COMMIT_PREFIX_INVALID` 错误码、C-V47 细化以及登记同步已完成，可供独立审查；**不代表任何 D-1/D-2 建议、9 步顺序、规范修订或实现已获批准或冻结**。前序状态 `R5_1_8_4_READY_FOR_INDEPENDENT_REVIEW`、`R5_1_8_3_READY_FOR_INDEPENDENT_REVIEW`、`R5_1_8_2_READY_FOR_INDEPENDENT_REVIEW`、`R5_1_8_FORMAL_NORMATIVE_SPEC_REVISION_READY_FOR_INDEPENDENT_REVIEW`、`DEC01_03_INTEGRATION_REGISTER_REVISED_READY_FOR_INDEPENDENT_REVIEW` 仅作历史记录。COMMIT decoder / B6-C、WITNESS_ACK decoder、Prefix-Aware Index、counter 持久化与真实 E2E 继续 `BLOCKED` / `TODO`；WITNESS_ACK 外层物理格式继续 `UNSPECIFIED/BLOCKED`。完成后立即停止，等待独立审查。


## 12. R5.1.8 正式规范修订同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `eb6238a5ad78541421b5ba42cd34fe7ce2ef1a72`；原分支/原 worktree 保留为历史状态，未触碰 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无其他文件修改 |
| COMMIT | 13 TLV tag 1–13、tag 7 完整 JD、tag 12 恒显式、顶层字符串禁 NUL 且绑定 JD、digest 不独立物理编码 |
| JD 双签 | `decider_key_id → decider_keys` 验 `decision_signature`；`actor_key_id → actor_keys` 验 `activation_confirmation_signature`；`key_id` 只作守卫 |
| 九步顺序 | 第 3 步身份/key ID 为不可信检索输入；第 4 步确定唯一可信公钥；第 5 步才验签；第 6 步用前序 `ValidatedCommitAnchor` |
| 三层边界 | `COMMIT_CANDIDATE_SCAN` / `ValidatedCommitAnchor` / `COMMIT_PRECHECK` 严格分离；最终 precheck 在阶段一全量检查后 |
| Counter | Witness 发行端 counter 与验证端 `M(witness_id)` 分离；阶段一全量完成前不写状态；事务内重读与同提交 |
| Domain | Receipt v2 只用 `DOMAIN_WITNESS_RECEIPT_V2`；V1 仅历史、不 fallback；JD 长度前缀 u32 BE |
| 未冻结 | WITNESS_ACK 外层 TLV tag/顺序/长度前缀/schema/domain 仍 `UNSPECIFIED/BLOCKED` |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；待独立审查，不表示 APPROVED。

### 12.1 R5.1.8.1 审查修正同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `d6556ace99a1d816a214c38cc83ada3ccc950fe5`；parent tree `09350d11cb956bc64397bf9f0e4c671369d97fad`；原 R5.1.8 分支/worktree 保留为历史状态，未触碰 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无其他文件修改 |
| 修正 A：单体验证边界 | `validate_commit_frame(fr, trust_root, deployment_ctx)` 只做单帧可独立验证，成功返回 `CommitValidationFact`（R5.1.8.4 起由 `CommitValidationOutcome` 承载）；不读取/比较 WITNESS_ACK、SERVING_ADMITTED 或其他 COMMIT |
| 修正 B：索引时机 | Stage A 公共帧 → Stage B 单体事实 → Stage C COMMIT 全局检查 → Stage D `ValidatedCommitIndex` → Stage E 依赖记录 → Stage F 最终判定 |
| 跨帧绑定 | 字段 9 / 字段 10 / activation 三元组 / SERVING_ADMITTED 引用 / 外层镜像全部在 Stage E 用 `ValidatedCommitAnchor` 执行 |
| 最终判定时机 | `COMMIT_PRECHECK` 仅在阶段一全部适用检查完成后（Stage F）产出；`ValidatedCommitIndex` / `ValidatedCommitAnchor` 不得冒充 |
| 真值向量 | C-V1–C-V16 语义不变；新增 C-V17–C-V26，覆盖单体/全局检查失败、candidate 误用、未来/歧义锚点、绑定失败与判定时机 |
| Counter | 发行端 counter 与验证端 `M(witness_id)` 分离；阶段一全量完成前不写任何 counter 状态 |
| 未冻结 | WITNESS_ACK 外层 TLV tag/顺序/长度前缀/schema/domain 仍 `UNSPECIFIED/BLOCKED` |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；待独立审查，不表示 APPROVED |

### 12.2 R5.1.8.2 撤销时间与锚点歧义修正同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `a58fa01e7cf4e2bac29b2a2a00f57ba92862efa3`；parent tree `36791677be8bd72c0778067706ca28a589ae2290`；`-04` 分支/worktree 保留不触碰 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无源码、测试、fixture、DEC01–04 或其他文件修改 |
| 修正 A：时间语义 | Stage B 单帧密码学/身份有效性、Stage C COMMIT 全局结构、Stage E 前序锚点、Stage F 当前最终判定四类边界已同步 |
| 撤销语义 | 原规范未显式定义生效 sequence 与追溯效力；最小候选定义（待确认）为非追溯、从撤销记录所在 sequence 起影响当前状态；`HIST-KEY-TIME` 仍为规范缺口 |
| `ValidatedCommitIndex` | 保存单帧事实、全局检查结果与前缀选择所需 sequence/activation/configuration 事实；不得简化为“当前有效”布尔值 |
| 修正 B：C-V23 | 不再把多个前序 COMMIT 直接判为 `AMBIGUOUS`；只有应用全部选择规则后仍无法唯一确定时才拒绝 |
| 新增向量 | C-V27–C-V37 在 R3.2.10 与 R3.2.10-R1 编号、数量与预期结果一致；C-V1–C-V26 编号保留，C-V23 仅修正错误宽泛判定 |
| 计数口径 | 矩阵行数变化不改变 8/27/33 与 27/33/61 字段槽位计数口径 |
| 边界保持 | COMMIT 13 TLV、完整 JD 双签、Receipt v2、DEC03 九步、counter 状态裁决与 WITNESS_ACK 外层 `BLOCKED` 不变；未运行 runtime tests；未进入 B6-C |

### 12.3 R5.1.8.3 历史前缀隔离与锚点选择契约同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `0288eb9cf933f9cad58c71075960578bb92fc372`；parent tree `f5f66095ac7d0a282806497c3f1eccd82a727e2d`；新目标分支/worktree 与远端同名分支均无冲突 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无源码、测试、fixture、DEC01–04 或其他文件修改 |
| 历史前缀 vs 完整日志 | Stage C 保留逐位置 `CommitPrefixFact`；Stage E 只读取 D 之前前缀；Stage F 独立执行完整日志检查；历史 ACCEPT 不等于完整日志 ACCEPT |
| Stage D 索引 | `Prefix-Aware ValidatedCommitIndex` 保存单帧事实与对应前缀状态，不支持单一 `current_valid: bool` 覆盖全部历史时刻 |
| selector | 只输入前缀索引与依赖记录 sequence；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity |
| 预选与验签 | 候选预选不是字段绑定或接受判定；DEC03 九步顺序、Trust Root 验签与 counter 状态裁决保持不变 |
| C-V34 / 新向量 | C-V34 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；C-V38–C-V45 在 R3.2.10 与 R3.2.10-R1 同编号、同数量、同预期；C-V1–C-V37 编号与语义保留 |
| 计数口径 | 矩阵行数与向量数变化不改变 8/27/33 与 27/33/61 字段槽位计数口径 |
| 边界保持 | R5.1.8.2 撤销时间语义、`HIST-KEY-TIME` 缺口、COMMIT 13 TLV、完整 JD 双签、Receipt v2、DEC03 九步、WITNESS_ACK 外层 `BLOCKED` 均不变；未运行 runtime tests；未进入 B6-C |

### 12.4 R5.1.8.4 单帧失败隔离与索引不变量闭合同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `bbe0cff4ad5971768b9928e4601f41625584fa14`；parent tree `26fa344ed0636227158c6730d8910b39de33b3c8`；目标本地/远端分支与 worktree 路径均无冲突 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无源码、测试、fixture、DEC01–04 或其他文件修改 |
| Stage B outcome | `CommitValidationOutcome` 区分 VALID / INVALID / UNKNOWN；确定错误不伪装 UNKNOWN；单帧失败不抛全局异常、不丢弃早期事实 |
| Stage C 传播 | `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 单调不改善；错误来源保留源 COMMIT sequence 与原始错误类别；后续 VALID 不清除；不静默删除 INVALID COMMIT |
| Stage D 索引 | entry 保存 outcome、sequence、前缀状态、错误来源与候选资格；仅 VALID + PREFIX_VALID + 满足规则可入合格候选集合 |
| Stage E / F | 历史查询只读 D 之前前缀；Stage F 独立拒绝含适用 INVALID COMMIT 的完整日志；`C1 -> W1 -> C2(invalid)` 为 W1 ACCEPT / 完整日志 REJECT；`C1 -> C2(invalid) -> W1` 为 W1 REJECT / 完整日志 REJECT |
| selector 错误分类 | 先查索引内部不变量；`INTERNAL_INDEX_INVARIANT_VIOLATION` 与 `COMMIT_ANCHOR_AMBIGUOUS` 严格分离；C-V34/C-V45/C-V49–C-V51 一致；WITNESS_ACK 与 SERVING_ADMITTED 路径同步 |
| 向量 | C-V46–C-V52 与 R3.2.10 同编号、同数量、同预期；C-V1–C-V45 编号与语义保留；C-V52 不可构造时如实标为防御性 selector 测试 |
| 边界保持 | 九步顺序、Receipt v2、COMMIT 13 TLV、JD 双签、counter 裁决、撤销时间语义候选定义、`HIST-KEY-TIME` 缺口与 WITNESS_ACK 外层 `BLOCKED` 不变；未运行 runtime tests；未进入 B6-C |

### 12.5 R5.1.8.5 `PREFIX_INVALID` selector → Stage E 传播闭合同步记录

| 同步项 | 结论 |
|---|---|
| 固定 parent | `92b69b9b58d8fc28e3b396b5b944ffb2a5b8c163`；parent tree `8cca62b52a1bc097c18e157221a3c984652d2799`；目标本地/远端分支与 worktree 路径均无冲突；主仓对象库不完整，parent 在权威发布仓校验通过 |
| 允许文件 | R3.2.4 / R3.2.6 / R3.2.10 / R3.2.10-R1 / 本登记册；无源码、测试、fixture、DEC01–04 或其他文件修改 |
| 传播链 | `CommitValidationOutcome` → `CommitPrefixFact` → `Prefix-Aware ValidatedCommitIndex` → `AnchorSelection` → Stage E fail-closed 决策；前缀失效事实不得在任一环丢失 |
| AnchorSelection | `invariant_violation` / `prefix_status` / `prefix_error_sources` / `unknown` / `unknown_code` / `status` / `anchor`；`prefix_status` 来自 D 的历史前缀事实，不由候选集合反推 |
| selector 冻结优先级 | ①内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 INVALID → `PREFIX_INVALID`；③UNKNOWN；④MISSING；⑤FUTURE；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 SELECTED；INVALID > UNKNOWN > VALID |
| 新错误码 | `COMMIT_PREFIX_INVALID`：`prefix_status = PREFIX_INVALID` 且索引合法时 Stage E fail closed，携带 `prefix_error_sources`（源 COMMIT sequence + 原始错误码 / 类别）；不混为 MISSING / AMBIGUOUS / 普通签名错误 |
| Stage E 伪代码 | 显式分支顺序 invariant_violation → PREFIX_INVALID → PREFIX_UNKNOWN → MISSING → FUTURE → AMBIGUOUS → 唯一 anchor；只有全部通过后才使用锚点 |
| 两条路径 | WITNESS_ACK 与 SERVING_ADMITTED 共用同一 selector 与错误优先级：`same prefix facts => same selector result => same prefix failure classification` |
| 三场景 | `C1->W1->C2(invalid)`：W1 ACCEPT、完整日志 REJECT；`C1->C2(invalid)->W1`：W1 因 `PREFIX_INVALID` 拒绝、不回退 C1；`C1->C2(unknown)->W1`：W1 因 `PREFIX_UNKNOWN` fail closed、不误报确定 INVALID、不回退 C1 |
| 向量 | 只细化 C-V47（selector `PREFIX_INVALID` + Stage E `COMMIT_PREFIX_INVALID` + 源错误 + 不回退 C1 + 完整日志 REJECT）；C-V46 / C-V48–C-V52 与 C-V1–C-V46 语义不变；两文件同编号同预期 |
| 边界保持 | 全部 R5.1.8.4 冻结项不变；DEC03 九步顺序不变；最终 `COMMIT_PRECHECK` 仍在阶段一全部适用检查后产生；不把规范设计通过写成运行时实现完成；未进入 B6-C，未运行 runtime tests |