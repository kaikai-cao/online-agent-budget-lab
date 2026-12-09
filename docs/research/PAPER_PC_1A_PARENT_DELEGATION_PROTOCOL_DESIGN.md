# PAPER-PC-1A — ParentDelegation Protocol Design & Freeze

**当前版本：R4.2.2（Monotonic Recovery State Closure）** ｜ **R4.2.1 基线：** `eabac5264799bcd8514cff092e99e3bbdb583a89` ｜ **R4.2 基线：** `ba534c87ece1f6e57b2546f4f18b198d15a27aec` ｜ **R4.1 基线：** `5f3d191f566b28a81f0978c19734381597a100ae` ｜ **R4 基线：** `71af132b40167bb491464dc3784983096ff5ec42` ｜ **R3 基线：** `e663b7f967e6630889e1b52425a2d3eaec6451d8` ｜ **R2 基线：** `5927af5d4bb1432eb8b49a4aac26fd10b423eb84` ｜ **R1 基线：** `3d556950e0f68ce557bf0e73280ccde587a6fb04`

**Type:** 只读源码复核 + 协议语义修订 + 文档交付。未修改任何生产代码、测试代码、电路、Native、Groth16 Setup、VK、Manifest、Grant v2、Proof Public Inputs、OpenAPI 或 WEB-1A～WEB-1D 验收文件，未运行任何代码测试。

**Evidence classes:** `SOURCE_VERIFIED` / `TEST_VERIFIED` / `REAL_E2E_VERIFIED` / `REPORTED` / `NOT_VERIFIED` / `PROPOSED`。

---

## 0. R2 修订记录

### 0.1 修订元数据

| 项目 | 值 |
|---|---|
| R3 Parent SHA | `5927af5d4bb1432eb8b49a4aac26fd10b423eb84` |
| R3 Parent 的父提交 | `3d556950e0f68ce557bf0e73280ccde587a6fb04` |
| R3 Branch | `paper-pc-1a-r3-parent-delegation-protocol-design` |
| R3 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r3-parent-delegation-protocol-design` |
| R2 Parent SHA | `3d556950e0f68ce557bf0e73280ccde587a6fb04` |
| Parent 的父提交 | `46e4f510d5c1e8339acf14988b1ab7c6b83602f8` |
| Branch | `paper-pc-1a-r2-parent-delegation-protocol-design` |
| Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r2-parent-delegation-protocol-design` |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试 |

### 0.2 R2 主要变更

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 增加 PI1 / PI2 / PI7 / PI16 四元绑定闭环，补上 **PI2 Host 侧比较** | §3.9、§5、§11 |
| 2 | 统一三类 commitment（Agent Fr / Credential Fr / Envelope SHA-256），Envelope 摘要改名为 `parent_delegation_digest` | §3.10、§6 |
| 3 | 修正时间语义：`not_before <= now < expires_at`；修正 PC-6 | §9.4、§12 |
| 4 | 修正 Role / Scope：`role=null` 不绕过非空集合；定义 Web 字符串 ↔ 电路枚举映射边界 | §3.11、§9.1 |
| 5 | Registry 增加专属 Domain、revision 持久化、回滚保护、有效期、最大陈旧度、撤销发布权 | §7 |
| 6 | 重写 Envelope 编码为**固定顺序、类型已知的 Canonical Binary Encoding**，消除字段数歧义 | §6.4、§6.6 |
| 7 | O-2 关闭为可执行设计；O-4 定义 v1 并发/幂等语义与新增状态；O-6 定义 Anchor 机制并列出预实现阻塞 | §9.4、§14 |
| 8 | 攻击矩阵扩展为 PC-1..PC-19 | §12 |
| 9 | T1–T6 更新，标出 BLOCKED 子项 | §15 |

### 0.3 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| PI1/PI2/PI7/PI16 绑定闭环，不可遗漏 PI2 | 已补齐四元绑定；PI2 采用 Host 侧等值比较；PI2 opening 的完整重算不可在 v1 无新增组件时完成 | §3.9、§11 | **FIXED（等值比较）/ PRE_IMPLEMENTATION_BLOCKER P-1（opening 重算）** |
| Commitment 类型统一，禁止把 SHA-256 当 PI2 | 三类值分表定义，Envelope 摘要更名 | §3.10、§6.5 | **FIXED** |
| 时间语义与 PC-6 | 明确开闭区间、时钟偏差、Key 有效期覆盖 `issued_at` | §9.4、§12 | **FIXED** |
| Role / Scope 语义 | `role=null` 仅表示 Parent 不限制；Task 仍必须给出枚举内角色；null 不得绕过 | §9.1、§9.2 | **FIXED（Host）/ OPEN_DECISION O-8（无角色任务）/ P-3（标签宇宙）** |
| Registry 新鲜度与撤销闭环 | 增加 Domain、revision 持久化、有效期、陈旧 fail-closed、撤销发布权 | §7 | **FIXED（设计）** |
| Envelope 编码与存储修订 | 改为固定顺序 Canonical Binary Encoding；定义 wire 容器与原始字节保存 | §6.4、§6.6 | **FIXED** |
| O-2 / O-4 / O-6 | O-2 关闭；O-4 给出 v1 状态机；O-6 给出 Anchor 机制并区分两套 Authority | §14 | **FIXED（O-2/O-4）、FIXED（O-6 机制）/ P-2（首个 Anchor 供给）** |
| 攻击矩阵更新 | 扩展 PC-10..PC-19，全部 PROPOSED | §12 | **FIXED** |
| T1–T6 更新 | 新增 PI2、四元约束、revision 持久化、Scope 映射、并发状态、Anchor | §15 | **FIXED** |

R1 仍保留为本报告的历史设计背景；所有 R2 新增或修改处以 **[R2]** 标注。

### 0.4 [R3] 修订记录

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 修正 op / target 数值域：位集合长度 vs 实际标量 ID；`op ∈ {1,2}`、`target ∈ {1,2,3}`、`role_id ∈ {0,1}` | §3.11、§9.2 |
| 2 | Replay / Exactly-once 全面重审：7 个崩溃窗口、Option A/B 比较，v1 选择 **At-most-once**，O-4 重新定级 | §9.5、§14 |
| 3 | Registry 签名改为固定顺序 Canonical Binary Encoding；冻结 PoP、撤销、单调撤销与回滚威胁边界 | §7.1–§7.4 |
| 4 | 新增 Root Authorization Anchor Document 规范与首个 Anchor 签署仪式；P-2 拆为 P-2A / P-2B | §7.6 |
| 5 | 解决 PI2 / T4 语义冲突：PI2 等值比较与 opening 一致性分离；统一 P-1、T4b、T4c、T5 状态 | §11.1、§14、§15 |
| 6 | Direct Parent → Child 深度收口：v1 固定 `path_depth=1 / max_depth=1 / remaining_depth=0` | §10 |
| 7 | Key 有效期与撤销对已签发 Delegation 的统一规则 | §9.4 |
| 8 | 攻击矩阵扩展为 PC-1..PC-27；T1–T6 重新标注 | §12、§15 |

### 0.5 [R3] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| op/target 数值域错误 | 确认源码为值 `{1,2}` / `{1,2,3}`；位索引 = 值 − 1；标签映射仍缺失 | §3.11、§9.2 | **FIXED（数值域）/ P-3（标签映射）** |
| P-3 标签映射 | 全仓库复核：Fixture/Native/测试/Web Task 均无 op/target 字符串映射；不虚构 | §9.2 | **PRE_IMPLEMENTATION_BLOCKER** |
| Replay / Exactly-once 崩溃窗口 | 分析 7 个窗口；v1 选择 At-most-once，拒绝重试不确定状态 | §9.5 | **FIXED（语义）/ O-4 降级为已闭合但非 Exactly-once** |
| Registry 精确签名编码 | 固定顺序二进制 + 长度前缀；PoP / 撤销消息逐字段冻结 | §7.1–§7.4 | **FIXED** |
| 单调撤销与回滚威胁 | 定义不可删除撤销、不可恢复 Key、本地/Registry 合并、磁盘快照信任假设 | §7.4–§7.5 | **CLARIFIED** |
| Root Anchor 规范 | 文档格式、签名消息、独立 Authority、revision、有效期、轮换、替换拒绝、唯一映射 | §7.6 | **FIXED（P-2A）** |
| 首个 Anchor 仪式 | 定义生成/签署/首次固定流程；尚未实际执行 | §7.6.2 | **PRE_IMPLEMENTATION_BLOCKER P-2B** |
| PI2 / T4 语义冲突 | PI2 等值比较可做（T4b）；opening 与 Envelope Scope 一致性不可做（T4c）；不再宣称闭环完成 | §11.1 | **FIXED（分层）/ P-1（T4c）** |
| 深度收口 | v1 强制 `max_depth=1 / remaining_depth=0`；`max_depth>1` 拒绝 | §10 | **FIXED** |
| Key 有效期规则 | Key 到期即终止其 Delegation；撤销立即生效；轮换使用新 Key | §9.4 | **FIXED** |
| 攻击矩阵与任务拆分 | 新增 PC-20..PC-27；T1–T6 逐项标注 BLOCKED | §12、§15 | **FIXED** |

R3 只修订规范文本；所有协议行为仍为 `PROPOSED`，未运行任何测试，未实现任何代码。

### 0.6 [R4] 修订记录

| 项目 | 值 |
|---|---|
| 固定 Parent SHA（R4） | `e663b7f967e6630889e1b52425a2d3eaec6451d8` |
| Parent 的父提交 | `5927af5d4bb1432eb8b49a4aac26fd10b423eb84` |
| R4 Branch | `paper-pc-1a-r4-identity-replay-depth-closure` |
| R4 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-identity-replay-depth-closure` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未修改） |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试、不改变研究方向 |

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 冻结 `agent_id` / `zkp_subject_id` / `agent_commitment` / `key_id` 四元身份，禁止用 `agent_id` 计算 Commitment | §3.12、§6.1、§7.1、§11 |
| 2 | Registry 拆分为 `agents[]` + `keys[]`，并冻结复合查找键 `(parent_agent_id, parent_key_id)` | §7.1、§7.2 |
| 3 | 撤销消息增加 `parent_agent_id` 主体绑定；区分 Key 撤销与 Delegation Serial 撤销 | §7.4 |
| 4 | At-most-once 增加 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` 外部调用意图、持久化顺序、重启恢复表与 CAS | §9.5 |
| 5 | 严格区分 Runtime Direct-only 策略与 ZKP Credential 内部深度 | §10.1 |
| 6 | 更正 R3 交付摘要中的"整数大端"表述（报告编码不变） | §0.6.1、§6.4 |
| 7 | 攻击矩阵扩展为 PC-1..PC-36；新增 PC-28..PC-36 | §12 |
| 8 | T1–T6 细化身份映射、复合 Key Lookup、At-most-once 恢复测试 | §15 |

#### 0.6.1 [R4] 字节序更正声明

R3 交付摘要曾把本报告的整数编码描述为"整数大端"，该说法**错误**，与本报告 §6.4 / §7.1 / §7.2 / §7.4 / §7.6 已冻结的编码不一致。R4 明确更正：

| 类型 | 编码 |
|---|---|
| 长度前缀 / `schema_version` / 计数 | `u32le` |
| `u64` 整数（revision、时间戳、depth、cost） | `u64le` |
| BLS12-381 Fr（Agent / Credential / Anchor commitment） | canonical 32-byte **big-endian** |
| Ed25519 公钥 / 签名 | 原始固定长度字节（32 / 64），不额外编码 |
| UTF-8 字符串 | `u32le(len) || utf8_bytes` |

本次更正只纠正交付摘要的表述，**不修改** R3 已冻结的字节序；任何实现必须以上表与本报告二进制规范为准。

### 0.7 [R4] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| Web Agent ID 与 ZKP Subject ID 无可信映射 | 源码确认 Web 无 `zkp_subject_id`；冻结 `AgentRecord` 映射与 `AgentCommit(zkp_subject_id)` | §3.12、§6.1、§7.1 | **FIXED（设计）/ 源码无现成绑定 SOURCE_VERIFIED** |
| Parent Key ID 查找歧义 | 冻结复合键 `(parent_agent_id, parent_key_id)`；禁止全局 `key_id` 查找 | §7.1、§7.2 | **FIXED** |
| Parent Revocation 主体绑定不完整 | 签名消息加入 `parent_agent_id`；签名主体必须匹配 Delegation 的 Parent | §7.4 | **FIXED** |
| At-most-once 缺少外部调用意图与恢复 | 新增 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING`、提交顺序、恢复表、CAS 与重试条件 | §9.5 | **FIXED（设计）/ UNKNOWN 窗口保留** |
| Direct-only 与 ZKP 深度混淆 | 拆分 Envelope 策略、Host 执行、Credential Opening 三个事实 | §10.1 | **CLARIFIED** |
| 字节序摘要错误 | 更正为 `u32le` / `u64le` / Fr BE；报告编码不变 | §0.6.1 | **FIXED（文档更正）** |
| PI2 Opening ↔ Envelope Scope 一致性 | 仍未解决，继续阻塞 T4c / PC-26 | §11.1、§14 | **PRE_IMPLEMENTATION_BLOCKER P-1** |
| 首个 Root Anchor 供给 | 格式已冻结，首次仪式未执行 | §7.6.2、§14 | **P-2A FIXED / P-2B PRE_IMPLEMENTATION_BLOCKER** |
| op/target 标签映射 | 仓库无真实映射，未虚构 | §9.2、§14 | **PRE_IMPLEMENTATION_BLOCKER P-3** |
| 攻击矩阵与任务拆分 | 新增 PC-28..PC-36；T3 / T4a / T5 细化 | §12、§15 | **FIXED** |

R4 只修订规范文本；所有协议行为仍为 `PROPOSED`，测试状态 `NOT_RUN`，未实现任何代码。

### 0.8 [R4.1] 修订记录

| 项目 | 值 |
|---|---|
| 固定 Parent SHA（R4.1） | `71af132b40167bb491464dc3784983096ff5ec42` |
| Parent 的父提交 | `e663b7f967e6630889e1b52425a2d3eaec6451d8` |
| R4.1 Branch | `paper-pc-1a-r4-1-retry-revocation-consistency` |
| R4.1 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-1-retry-revocation-consistency` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未修改） |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试、不关闭 P-1 / P-2B / P-3 |

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 冻结"进入任何外部调用意图后不得自动重试"；`BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` 不得转入 `FAILED_RETRYABLE` | §9.5.3–§9.5.7、§9.5.9 |
| 2 | 明确拒绝且可证明无副作用 → `FAILED_TERMINAL`；无法确认 → `UNKNOWN` | §9.5.3、§9.5.4、§9.5.9 |
| 3 | Parent Key 级撤销与到期纳入 Runtime 校验顺序、错误码与测试 | §7.4、§9.4、§11、§12、§15 |
| 4 | 新增 PC-37（Key-wide Revocation）与 PC-38（Key Expiry） | §12 |
| 5 | Registry 登记流程改为 `AgentRecord` + `KeyRecord` 分离；PoP 字段不变 | §7.2、§13 |
| 6 | 同步 T2 / T4a / T5 与 §14 风险说明 | §14、§15 |

### 0.9 [R4.1] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| `BUDGET_SUBMITTING` 与 `FAILED_RETRYABLE` 冲突 | 冻结：进入任何外部调用意图后该 authorization 不得自动重试 | §9.5.3、§9.5.4、§9.5.7 | **FIXED** |
| Coordinator 明确拒绝被误允许自动重试 | 明确拒绝且有未消费证明 → `FAILED_TERMINAL`；不自动重试 | §9.5.3、§9.5.4 | **FIXED** |
| 明确拒绝与不确定响应混淆 | 分开定义：`FAILED_TERMINAL` vs `UNKNOWN` | §9.5.3、§9.5.9 | **CLARIFIED** |
| Key-wide 撤销未进入 Runtime 顺序 | §11 第 5 步补全 Key 级错误码，并先验 Key 状态再验 Serial | §11 | **FIXED** |
| Key 到期未纳入测试闭环 | 新增 PC-38，并同步 T2 / T4a / T5 | §12、§15 | **FIXED（设计）/ NOT_RUN** |
| Key-wide 撤销缺测试 | 新增 PC-37，覆盖同 Agent 多 Key / 同 Key 多 Delegation | §12、§15 | **FIXED（设计）/ NOT_RUN** |
| Registry 登记残留旧字段结构 | 改为 `AgentRecord` + `KeyRecord` 七步流程；PoP 消息不扩展 | §7.2、§13 | **FIXED** |
| P-1 / P-2B / P-3 | 本阶段不关闭 | §14、§16 | **保持 PRE_IMPLEMENTATION_BLOCKER** |

R4.1 只修订规范文本；所有协议行为仍为 `PROPOSED`，测试状态 `NOT_RUN`，未实现任何代码。

### 0.10 [R4.2] 修订记录

| 项目 | 值 |
|---|---|
| 固定 Parent SHA（R4.2） | `5f3d191f566b28a81f0978c19734381597a100ae` |
| Parent 的父提交 | `71af132b40167bb491464dc3784983096ff5ec42` |
| Parent 的祖父提交 | `e663b7f967e6630889e1b52425a2d3eaec6451d8` |
| R4.2 Branch | `paper-pc-1a-r4-2-key-validity-effect-evidence` |
| R4.2 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-2-key-validity-effect-evidence` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未修改） |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试、不关闭 P-1 / P-2B / P-3 |

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 冻结 Parent Key 签发时与当前验证时的双时间检查，二者不可互相替代 | §9.4、§11 |
| 2 | 冻结 Runtime Key 判定顺序（签发时间 → 当前时间 → Key 撤销 → Serial 撤销） | §9.4 |
| 3 | 新增 PC-39（签发时 Key 尚未生效） | §12、§15 |
| 4 | 定义 `budget_effect_status` / `dispatch_effect_status` 与五个副作用状态 | §9.5.3 |
| 5 | 冻结外部副作用证据的逻辑字段、原子持久化顺序与不可覆盖规则 | §9.5.4–§9.5.7 |
| 6 | 新增 PC-40 / PC-41 / PC-42 | §12、§15 |
| 7 | 同步 T2 / T3 / T4a / T5 与 §14 风险说明 | §14、§15 |

### 0.11 [R4.2] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| 仅检查当前 Key 有效性，遗漏签发时间 | 冻结双时间检查，二者独立执行 | §9.4、§11 | **FIXED** |
| Key 撤销与有效期混淆 | 有效期、撤销、Serial 撤销三类状态分离 | §7.4、§9.4 | **CLARIFIED** |
| Runtime 判定顺序未冻结 | 冻结 7 步顺序，全部在 CLI / Budget / Dispatch 之前 | §9.4 | **FIXED** |
| 状态机未记录外部副作用事实 | 新增 `budget_effect_status` / `dispatch_effect_status` | §9.5.3 | **FIXED（设计）** |
| 预算成功证据可能丢失 | 预算证据与 `BUDGET_CONSUMED` 原子提交 | §9.5.4 | **FIXED（设计）** |
| `FAILED_TERMINAL` 清空已扣预算事实 | 明确保留 `CONFIRMED_APPLIED` / `CONFIRMED_NOT_APPLIED` 组合 | §9.5.4、§9.5.9 | **FIXED（设计）** |
| `UNKNOWN` 覆盖已确认副作用 | 追加式证据、不可覆盖规则 | §9.5.6 | **FIXED（设计）** |
| Coordinator / Executor 现有可验证回执 | 只读核验：预算成功回执与执行回执存在；拒绝无签名回执 | §9.5.10 | **NOT_VERIFIED（受限）** |
| PC-39..PC-42 | 已加入矩阵，测试状态 `PROPOSED / NOT_RUN` | §12、§15 | **FIXED（规划）** |
| P-1 / P-2B / P-3 | 本阶段不关闭 | §14、§16 | **保持 PRE_IMPLEMENTATION_BLOCKER** |

R4.2 只修订规范文本；所有协议行为仍为 `PROPOSED`，测试状态 `NOT_RUN`，未实现任何代码。

### 0.12 [R4.2.1] 修订记录

| 项目 | 值 |
|---|---|
| 固定 Parent SHA（R4.2.1） | `ba534c87ece1f6e57b2546f4f18b198d15a27aec` |
| Parent 的父提交 | `5f3d191f566b28a81f0978c19734381597a100ae` |
| Parent 的祖父提交 | `71af132b40167bb491464dc3784983096ff5ec42` |
| R4.2.1 Branch | `paper-pc-1a-r4-2-1-signature-recovery-evidence` |
| R4.2.1 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-2-1-signature-recovery-evidence` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未修改） |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试、不关闭 P-1 / P-2B / P-3 |

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 冻结验签优先的 8 步统一顺序：Registry Trust → 未认证解析 → 复合键查找 → Parent Signature → 签发时有效性 → 当前有效性 → 撤销 → 授权绑定 | §9.4、§11 |
| 2 | 明确验签前 Envelope 字段仅为不可信查询选择器 | §9.4、§14 |
| 3 | 重写 Coordinator / Web / Executor 能力矩阵，基于固定 Parent 源码 | §9.5.10 |
| 4 | 冻结 Lookup 正向 / 否定 / 异常语义与 read-only lookup 边界 | §9.5.5、§9.5.7、§9.5.9 |
| 5 | 明确 `ToolExecutionDenied` 的本地前置拒绝与远程/后置歧义 | §9.5.3、§9.5.4、§12 |
| 6 | 冻结 `ExecutionReceipt FAILED` 不等于未派发 | §9.5.10、§12 |
| 7 | PC-40 拆为 Scenario A / B；不新增 PC 编号 | §12 |
| 8 | 同步 T2 / T3 / T4a / T5 与 §14 风险 | §14、§15 |

### 0.13 [R4.2.1] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| §9.4 与 §11 的验签/Key 顺序冲突 | 统一为 8 步规范顺序，§11 用映射表对应 | §9.4、§11 | **FIXED** |
| 验签前字段被提前信任 | 明确仅作不可信查询选择器 | §9.4、§14 | **FIXED** |
| Coordinator Lookup 能力描述过宽 | 以源码核验并区分 API / 回执验证 / Web 恢复 / Executor 查询 | §9.5.10 | **FIXED（审计）/ NOT_IMPLEMENTED（Web）** |
| 查询未命中被当作未扣费 | 冻结 `found=false` 不构成终态否定证据，保持 `UNKNOWN` | §9.5.5、§9.5.10 | **FIXED** |
| 查询异常被当作拒绝 | 超时/5xx/签名无效/字段不匹配一律 `UNKNOWN` | §9.5.10 | **FIXED** |
| Lookup 被误认为可重试依据 | 冻结 read-only lookup ≠ retry，不放宽 At-most-once | §9.5.9 | **FIXED** |
| `ToolExecutionDenied` 一律视为未派发 | 按调用位置与进程边界分类；后置校验失败可为 UNKNOWN | §9.5.10、§12 | **FIXED（审计）** |
| `ExecutionReceipt FAILED` 被当作未派发 | 源码证明 FAILED 表示 `execute()` 已调用并抛错 | §9.5.10、§12 | **FIXED** |
| PC-40 预期过宽 | 拆为 Scenario A（本地前置拒绝）/ Scenario B（远程或不确定） | §12 | **FIXED（规划）/ NOT_RUN** |
| P-1 / P-2B / P-3 | 本阶段不关闭 | §14、§16 | **保持 PRE_IMPLEMENTATION_BLOCKER** |

R4.2.1 只修订规范文本；所有协议行为仍为 `PROPOSED`，测试状态 `NOT_RUN`，未实现任何代码。

### 0.14 [R4.2.2] 修订记录

| 项目 | 值 |
|---|---|
| 固定 Parent SHA（R4.2.2） | `eabac5264799bcd8514cff092e99e3bbdb583a89` |
| Parent 的父提交 | `ba534c87ece1f6e57b2546f4f18b198d15a27aec` |
| Parent 的祖父提交 | `5f3d191f566b28a81f0978c19734381597a100ae` |
| R4.2.2 Branch | `paper-pc-1a-r4-2-2-monotonic-recovery` |
| R4.2.2 Worktree | `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-2-2-monotonic-recovery` |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2`（未修改） |
| 唯一修改文件 | `docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` |
| 变更性质 | 只修订设计报告，不实现、不测试、不关闭 P-1 / P-2B / P-3 |

| # | 变更 | 涉及章节 |
|---|---|---|
| 1 | 冻结 `dispatch_intent_ever_recorded` 历史事实，当前 `dispatch_effect_status` 不得覆盖它 | §9.5.3 |
| 2 | Budget Lookup 正向结果只更新 Budget Effect；是否恢复 `BUDGET_CONSUMED` 由 Dispatch 历史决定 | §9.5.4、§9.5.10 |
| 3 | 新增 Lookup 四种恢复情况（从未 Dispatch / 已进入 Dispatch / 已确认 Dispatch / 终态冲突） | §9.5.10 |
| 4 | 冻结副作用证据单调性：只追加、不删除、不覆盖、不降级 | §9.5.6 |
| 5 | 恢复状态表加入 Dispatch 历史维度 | §9.5.5 |
| 6 | `authorization_attempts` 增加 `operation_id UNIQUE, IMMUTABLE`，并冻结 `Task.id` 初始化关系 | §8、§9.5.7 |
| 7 | PC-40 Scenario A 精确到预算后的第二次本地前置校验（`prepare_tool_call` / `_verify_admission`） | §12 |
| 8 | 同步 T3 / T5 与 §14 风险；不新增 PC 编号 | §14、§15 |

### 0.15 [R4.2.2] 独立审查响应矩阵

| 审查项 | 结论 | 处理位置 | 状态 |
|---|---|---|---|
| Budget Lookup 可能导致重复 Dispatch | 冻结：Lookup 只更新 Budget Effect；一旦有 Dispatch 意图历史，禁止恢复 `BUDGET_CONSUMED` | §9.5.4、§9.5.10 | **FIXED** |
| Dispatch Intent 历史可能丢失 | 引入 `dispatch_intent_ever_recorded`，由追加式证据或历史状态推导 | §9.5.3、§9.5.5 | **FIXED** |
| `found=false` 降级已确认事实 | 冻结不降级规则 | §9.5.6、§9.5.10 | **FIXED** |
| `authorization_attempts` 缺 `operation_id` | 增加独立、持久、不可变字段并冻结初始化关系 | §8、§9.5.7 | **FIXED** |
| PC-40 Scenario A 范围过宽 | 精确限定为预算后的第二次本地前置校验，排除 `execute_once` / `registry.dispatch` 之后 | §12 | **FIXED（规划）/ NOT_RUN / NOT_VERIFIED** |
| PC 编号 | 不新增；PC-1..PC-42 保持不变 | §12 | **FIXED** |
| P-1 / P-2B / P-3 | 本阶段不关闭 | §14、§16 | **保持 PRE_IMPLEMENTATION_BLOCKER** |

R4.2.2 只修订规范文本；所有协议行为仍为 `PROPOSED`，测试状态 `NOT_RUN`，未实现任何代码。

---

## 1. Executive Summary

S1.2 / S1.3 已确认：R_auth Auth Scope Chain 只在**电路层**证明一条凭据链的身份、深度与 Scope 关系（C3）；Web Runtime 层没有可信的 Parent → Child 授权。`delegations` 表是未签名 CRUD；`cryptographic_authorization_verified` 恒为 `false`；`Task.assigned_agent_id` 直接决定 Profile；`parent_authorization_digest` / `nonce` 是 Issuer 背书的不透明常量；R_auth 的 `parent_agent_commit`、`root_authorization_commit`、`terminal_credential_commitment` 完全不被 Runtime Gate 检查。

R2 在 R1 的 Option B 基础上补齐四个绑定：

```text
PI1  root_authorization_commit      ← 部署 Root Authorization Anchor（可信配置）
PI2  terminal_credential_commitment ← ParentDelegation 签署的 child_terminal_credential_commitment
PI7  parent_agent_commit            ← Registry 中已验证的 Parent Agent Commitment
PI16 terminal_exec_agent_commit     ← Registry AgentRecord.agent_commitment
                                       = AgentCommit(zkp_subject_id)，且等于 Profile.subject_id 的映射值
```

四者中，PI1 / PI7 / PI16 可在 v1 完整 Host 侧校验；**PI2 可以做等值比较（T4b），但"opening ↔ Envelope Scope 一致性"不可验证（T4c）**，列为 `PRE_IMPLEMENTATION_BLOCKER P-1`，不得用假设掩盖。R3 明确：v1 不宣称 ParentDelegation/ZKP 一致性闭环已经完成。

R4 冻结身份与恢复语义：`agent_id`（Web / Registry 主键）与 `zkp_subject_id`（R_auth / Execution Grant 主体）是两个不同标识；`agent_commitment = AgentCommit(zkp_subject_id)`，禁止用 `agent_id` 计算；Registry 以 `AgentRecord` 固定唯一映射，Parent Key 以复合键 `(parent_agent_id, parent_key_id)` 查找。Replay 仍为 **At-most-once**，但补充 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` 外部调用意图与崩溃恢复规则；`UNKNOWN` 不自动重试。Direct-only 是 Envelope + Host 策略，不等于 PI2 Opening 已证明 `max_depth=1`。字节序以 `u32le` / `u64le` / Fr BE 为准（§0.6.1）。

R4.1 统一重试与撤销语义：一旦进入 `BUDGET_SUBMITTING` 或 `DISPATCH_SUBMITTING`，本次 authorization **不得自动重试**；明确拒绝且可证明未消费/未派发 → `FAILED_TERMINAL`，无法确认 → `UNKNOWN`。Parent Key 级撤销与到期进入 Runtime 第 5 步校验，并新增 PC-37 / PC-38；Registry 登记改为 `AgentRecord` + `KeyRecord`。P-1 / P-2B / P-3 保持不变。

R4.2 补齐两项语义：Parent Key 必须同时满足**签发时有效**（`key.not_before <= delegation.issued_at < key.not_after`）与**当前验证时有效**（`key.not_before <= now < key.not_after`），二者独立检查，新增 PC-39；授权状态与外部副作用证据分离，定义 `budget_effect_status` / `dispatch_effect_status` 与 `authorization_effect_evidence`，冻结原子持久化与不可覆盖规则，新增 PC-40..PC-42。

R4.2.1 统一验签顺序与恢复边界：Envelope 在 Parent Signature 验证成功前只能作为**不可信查询选择器**；冻结 Registry Trust → 未认证解析 → 复合键查找 → Parent Signature → 签发时有效性 → 当前有效性 → 撤销 → 授权绑定的 8 步顺序。Coordinator 具备只读 Operation Lookup（成功回执可验证），但 Web Runtime **未接入**自动恢复；`found=false` 不构成未扣费证明。`ToolExecutionDenied` 仅在本地 `registry.dispatch` 之前抛出时才可视为未派发，`ExecutionReceipt FAILED` 不等于未派发。

R4.2.2 冻结恢复单调性：`dispatch_intent_ever_recorded` 是只增不减的历史事实；Budget Lookup 正向结果只更新 Budget Effect，是否恢复 `BUDGET_CONSUMED` 由 Dispatch 历史决定，已进入 Dispatch 意图后不得回到 `BUDGET_CONSUMED`。`authorization_attempts.operation_id` 作为 `UNIQUE, IMMUTABLE` 字段，由 `Task.id` 初始化；PC-40 Scenario A 精确限定为预算后的第二次本地前置校验（`prepare_tool_call` / `_verify_admission`，`execute_once` 之前）。

推荐方案仍为 **Option B：独立签名信封 + 独立 Parent Key Registry**。R_auth 17 PI、电路、Groth16 Setup、VK、Manifest、Grant v2、官方 CLI 全部保持；无需重新 Setup。v1 冻结为 `path_depth=1 / max_depth=1 / remaining_depth=0`，即 Direct Parent → Child，且 Child 不得继续委托。

R3 同时冻结：Registry / PoP / 撤销的二进制签名编码；Root Anchor 文档格式（P-2A）；Replay 选择 **At-most-once**（非 Exactly-once）；op/target 实际数值域 `{1,2}` / `{1,2,3}`。仍存三个预实现阻塞：`P-1`（PI2 opening）、`P-2B`（首个 Anchor 供给）、`P-3`（op/target 标签映射）。

最终状态：

```text
PAPER-PC-1A-R4.2.2
= READY_FOR_INDEPENDENT_REVIEW
```

---

## 2. 固定 Parent 与 Git Gate 证据

| 项目 | 值 | 状态 |
|---|---|---|
| Repository | `kaikai-cao/online-agent-budget-lab` | SOURCE_VERIFIED |
| 固定 Parent SHA（R4.2.2） | `eabac5264799bcd8514cff092e99e3bbdb583a89` | SOURCE_VERIFIED |
| Parent 的父提交（R4.2.2） | `ba534c87ece1f6e57b2546f4f18b198d15a27aec` | SOURCE_VERIFIED |
| R4.2.2 Branch / Worktree | `paper-pc-1a-r4-2-2-monotonic-recovery` / `D:\Research\online-agent-budget-lab-paper-pc-1a-r4-2-2-monotonic-recovery` | SOURCE_VERIFIED |
| R4.2.1 Commit（历史基线） | `eabac5264799bcd8514cff092e99e3bbdb583a89` | SOURCE_VERIFIED |
| Publish Root | `84fbb342910015acfdc2d293c4f6b5e37a3995a2` | SOURCE_VERIFIED |
| Publish Root 是 Parent 祖先 | `merge-base --is-ancestor` exit 0 | SOURCE_VERIFIED |
| 目标本地/远端分支 | 门禁时均不存在（`git branch --list` / `ls-remote --heads` 均为空） | SOURCE_VERIFIED |
| 目标 Worktree | 创建前不存在 | SOURCE_VERIFIED |
| 源报告 | 存在于 Parent tree（`git show eabac52:docs/research/PAPER_PC_1A_PARENT_DELEGATION_PROTOCOL_DESIGN.md` 可读） | SOURCE_VERIFIED |
| 源仓库 status | 干净 | SOURCE_VERIFIED |
| Commit SHA | REPORTED：见交付消息 | REPORTED |
| Push | REPORTED：见交付消息（远端 = 本地 HEAD） | REPORTED |

未执行 `reset` / `clean` / `rebase` / force push；未修改 Publish Root 或历史 Worktree。

---

## 3. 当前协议与源码事实

### 3.1 Web Agent：没有可信身份绑定

| 事实 | 证据 | 状态 |
|---|---|---|
| Agent 只保存 `public_key_ref` 字符串 | `web/server.py:381-398`（389） | SOURCE_VERIFIED |
| `id` 是 Web 生成的随机 UUID，不是 ZKP 主体标识 | `web/server.py:383` | SOURCE_VERIFIED |
| 表无 `zkp_subject_id`；全仓库 `.py` 检索 `zkp_subject_id` 无匹配 | `web/store.py:21-30` | SOURCE_VERIFIED |
| `agent_commitment` 由 HTTP 客户端提交，仅偶数长度 hex 校验（≤256 字符），可为 `null`，不校验是否等于任何主体映射 | `web/server.py:390`；`web/validation.py:54-64` | SOURCE_VERIFIED |
| 表无公钥字节、指纹、有效期、注册者 | `web/store.py:21-30` | SOURCE_VERIFIED |
| 全仓库无 `public_key_ref → 公钥` 解析或验签 | 全局 `.py` 检索仅存储/展示引用 | SOURCE_VERIFIED |

结论：Agent ID、客户端提交的 `agent_commitment` 与真实公钥、ZKP 主体之间**没有可信绑定**；Web 层不能作为身份映射的可信来源。

### 3.2 Web Delegation：CRUD 记录

| 事实 | 证据 | 状态 |
|---|---|---|
| 字段：`credential_id`、`parent_credential_commitment`、`path_depth`、`remaining_depth`、`max_depth`、`expiry`、`policy_version`、`cost_cap`、`scope_json`、`status` | `web/store.py:31-46` | SOURCE_VERIFIED |
| 无签名、无 Parent Key ID、无 Child commitment、无 `issued_at`、无 nonce | 同上 | SOURCE_VERIFIED |
| `status` 固定 `DRAFT`，无状态机 | `web/server.py:454` | SOURCE_VERIFIED |
| 缺少 `parent_credential_commitment` 时服务端用 `sha256("P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1" || credential_id)` 自造 | `web/server.py:429-435` | SOURCE_VERIFIED |
| 响应投影恒 `record_created=true`、`cryptographic_authorization_verified=false` | `web/server.py:400-413,547-570` | SOURCE_VERIFIED |
| Scope 仅 `op[] / target[] / resource[] / role[]`，无 Tool Schema、无预算 | `web/validation.py:122-137` | SOURCE_VERIFIED |
| 无删除/撤销/激活路由 | `web/server.py:663-666` | SOURCE_VERIFIED |

### 3.3 Web Task：与 Delegation 无关联

| 事实 | 证据 | 状态 |
|---|---|---|
| `tasks` 无 `delegation_id` | `web/store.py:47-64` | SOURCE_VERIFIED |
| `assigned_agent_id` 可为空，只检查存在性 | `web/server.py:469-481` | SOURCE_VERIFIED |
| `parent_task_id` 只用于继承 `root_task_commitment` 与计算 commitment | `web/server.py:478-520` | SOURCE_VERIFIED |
| Authorize 按 Task → `assigned_agent_id` → Profile，不查询 Delegation | `web/server.py:228-289`；`web/runtime_execution.py:404-422` | SOURCE_VERIFIED |
| Task 响应同样 `cryptographic_authorization_verified=false` | `web/server.py:540-542` | SOURCE_VERIFIED |
| Task 有可选 `role`（可为 null） | `web/server.py:475`；`web/store.py:59` | SOURCE_VERIFIED |

### 3.4 Grant v2 / Executor Authorization

| 事实 | 证据 | 状态 |
|---|---|---|
| 16 字段，含 `parent_authorization_digest` / `nonce` | `src/online_budget/grants.py:243-248` | SOURCE_VERIFIED |
| digest 仅校验 64 位小写 hex，无语义 | `grants.py:259-261` | SOURCE_VERIFIED |
| Issuer 签名覆盖整个 unsigned payload | `grants.py:275-281,303-324` | SOURCE_VERIFIED |
| 两值来自部署 Profile 模板，Runtime 原样传入 | `web/runtime_execution.py:50-60,168-175,318-321` | SOURCE_VERIFIED |
| Profile 22 字段无 Parent ID、公钥、签名 | `web/runtime_execution.py:62-85,184-207` | SOURCE_VERIFIED |
| Executor Authorization 由同一 Issuer 签发，不涉及 Parent | `src/online_budget/executor_authorization.py:26-35,285-362` | SOURCE_VERIFIED |

### 3.5 Runtime 执行顺序与 Gate 实际绑定

`web/runtime_execution.py:404-453` → `src/online_budget/agent_runtime.py:280-371`：

1. `task.assigned_agent_id` → Profile（`:411-412`）。
2. `op ∈ allowed_tools`、`resource == profile.resource_id`、`requested_cost == profile.requested_cost`（`:414-419`）。
3. 用 Profile 模板现签 Execution Grant（`:421`）。
4. 构造 Proof Gate（`:424-430`）。
5. `run_tool_call`：Binding → Proof Gate → Executor Authorization → 预算准入 → 回执 → Dispatch（`agent_runtime.py:280-371`）。

Gate 仅比较：

- `resource_edge_root_id` 可信 UUID（`agent_runtime.py:209-233`）；
- `vk_set_id` 固定集合（`:169-172`）；
- 4 个 terminal binding：arguments / requested_cost / exec_agent_commit / resource_commit（`:178-194`）；
- CLI `outcome == "VALID"`（`:195-207`）。

**Gate 不读取 PI1 / PI2 / PI7，也不查询 Delegation。**

### 3.6 R_auth 17 个 Public Inputs

`experiments/p2_5_1_b3_3_1_auth_scope_chain/src/native.rs:310-333`：

| PI | 字段 | 电路内来源 | 当前 Gate |
|---|---|---|---|
| 1 | `root_authorization_commit` | root witness 的 Poseidon 哈希（`circuit.rs:664-678`） | 不检查 |
| 2 | `terminal_credential_commitment` | 终端 credential 的 Poseidon 哈希（`circuit.rs:934`） | 不检查 |
| 3–6 | root/subtask/assignment/task commit | witness | 不检查 |
| 7 | `parent_agent_commit` | 终端 credential 的**前一跳 subject**（`circuit.rs:908-915,935`） | 不检查 |
| 8–13 | o2 / allocation / edge / resource root commit | witness | 不检查 |
| 14 | `terminal_arguments_commit` | binding | 检查 |
| 15 | `terminal_requested_cost` | binding | 检查 |
| 16 | `terminal_exec_agent_commit` | 终端 subject（`circuit.rs:1091-1109`） | 检查 |
| 17 | `terminal_resource_commit` | binding | 检查 |

### 3.7 `parent_task_assignment_message` 实际能力

`host.rs:3` 明确"不验签、不属于 R1CS 关系"；`:12-13` 定义 domain `P2_5_1_PARENT_TASK_ASSIGNMENT_V1` 与 schema 1；`:187-205` 只构造 `domain || 0x00 || u32le(schema) || 3×Fr`。

| 问题 | 事实 | 状态 |
|---|---|---|
| 构造什么消息 | 3 个 Fr + domain + schema 的确定性字节串 | SOURCE_VERIFIED |
| 是否签名 / 验签 | 均为否 | SOURCE_VERIFIED |
| 可信 Parent 公钥映射 | 不存在 | SOURCE_VERIFIED |
| 是否被 Web Runtime 调用 | 否（仅 `host.rs` 与 `tests/auth_scope_chain.rs:529-556`） | SOURCE_VERIFIED |
| 可复用性 | 仅可复用其 domain separation 先例 | PROPOSED |

### 3.8 S1.2 / S1.3 保留结论

| 结论 | 证据 | 状态 |
|---|---|---|
| Web Delegation CRUD 不是密码学授权凭证 | `PAPER_S1_2_...:48-50,69-85` | REPORTED，源码复核一致 |
| `parent_authorization_digest` / `nonce` 未解析、未消费 | 同上 `:100-112,138`；`grants.py:259-261` | SOURCE_VERIFIED |
| Parent / Root commitment 未绑定可信记录 | 同上 `:203-210`；`agent_runtime.py:150-207` | SOURCE_VERIFIED |
| C3 仅电路层身份链、深度、Scope | `PAPER_S1_3_...:26-31,154-177` | REPORTED |
| Parent signature trust anchor 为 `NOT_VERIFIED` | 同上 `:176` | REPORTED |

### 3.9 [R2] PI1 / PI2 / PI7 / PI16 的精确含义

| PI | 精确含义（源码） | 可信值来源（本设计） | 新协议检查 |
|---|---|---|---|
| PI1 | root credential 的 Poseidon commitment：`root subject / root scope / root state / root issuer / root epoch / root nonce`（`native.rs:458-469`；`circuit.rs:664-678`） | **Trusted Root Authorization Anchor**（部署配置） | `PI1 == anchor[root_id]`，且 `anchor.root_commit == ParentDelegation.root_authorization_commit` |
| PI2 | 终端 credential 的 Poseidon commitment：`subject / parent_credential_commit / scope_commit / state_commit / issuer / epoch / nonce`（`native.rs:440-456,480-492`；`circuit.rs:934`） | ParentDelegation 签署的 `child_terminal_credential_commitment` | **新增 Host 等值比较**；opening 重算见 `P-1` |
| PI7 | 终端 credential **直接前一跳**的 `subject_agent_commit`（`native.rs:505-509`；`circuit.rs:908-915,935`） | Registry 中 `(parent_agent_id, parent_key_id)` 命中的 AgentRecord | `PI7 == delegation.parent_agent_commitment == registry[(parent_agent_id,parent_key_id)].agent_commitment` |
| PI16 | 终端 credential 的 `subject_agent_commit`（`native.rs:501-503`；`circuit.rs:1091-1109`） | Registry 中 Child AgentRecord 的 `agent_commitment` | `PI16 == delegation.child_agent_commitment == registry[child_agent_id].agent_commitment == AgentCommit(profile.subject_id)` |

必须确认的四点（逐条）：

1. **PI2 确实等于电路终端 Credential Commitment**：`circuit.rs:934` `selected.enforce_equal(&expected_terminal)`，`selected` 来自 credential selector；`native.rs:480-492` 给出终端 credential commitment 定义。SOURCE_VERIFIED。
2. **PI7 确实是 Direct Parent Agent Commitment**：`circuit.rs:908-915` 构造 `selected_parent_agent = Σ selector_i · cred[i-1].subject_agent_commit`，`:935` 与 PI7 相等。SOURCE_VERIFIED。
3. **PI16 与终端 credential subject 有电路约束**：`circuit.rs:1091-1109` `req_exec_agent_commit == selected_exec_agent`，`selected_exec_agent = Σ selector_i · cred[i].subject_agent_commit`。SOURCE_VERIFIED。
4. **PI1 不是自证**：PI1 只由 witness 计算（`circuit.rs:664-678`），电路内没有外部锚；必须由 Host 用部署 Anchor 校验，否则证明者可以自选 root。SOURCE_VERIFIED。

> `P-1`：Host 只能比较 PI2 与 Parent 签署值；若要证明"该 commitment 对应的 credential 的 scope/state 就是信封明文字段"，需要重算 Poseidon。Python 侧没有 Poseidon 实现，Rust 侧也没有"输入 opening 输出 commitment"的 Host Helper。这一点必须作为预实现阻塞解决，见 §14。

### 3.10 [R2] 三类值：Agent Commitment / Credential Commitment / Envelope Digest

| 类型 | 语义 | 算法 | Domain | 模数/字节序 | 是否 PI | 允许非规范 |
|---|---|---|---|---|---|---|
| **Agent Commitment**（Fr） | 把 ZKP 主体标识 `zkp_subject_id` 映射为 R_auth Fr | `SHA256(domain ∥ 0x00 ∥ utf8(zkp_subject_id))`，按 **little-endian** 解释后 mod Fr；wire 输出 **32 字节 big-endian 小写 hex** | `P2_5_1_AGENT_COMMIT_V1`（`src/online_budget/runtime_commitments.py:77`；Rust `native.rs:54-60`） | BLS12-381 Fr；BE hex | PI7 / PI16 的目标值 | 否；≥ 模数拒绝 |
| **Child Terminal Credential Commitment**（Fr） | 终端 credential 的 Poseidon commitment | `Poseidon(domain_fr(DOMAIN_AGENT_CREDENTIAL), 1, subject, parent_credential_commit, scope_commit, state_commit, issuer, epoch, nonce)`（`native.rs:440-456`） | `P2_5_1_AGENT_CREDENTIAL_V1`（`native.rs:28`） | Fr；BE hex | **PI2** | 否 |
| **ParentDelegation Digest**（SHA-256，非 Fr） | 对签名消息的 SHA-256，仅用于存储、索引、幂等 | `SHA256(ASCII("P2_5_1_PARENT_DELEGATION_DIGEST_V1") ∥ 0x00 ∥ signed_message)` | `P2_5_1_PARENT_DELEGATION_DIGEST_V1` | SHA-256 32 字节 | **不是任何 PI** | 不适用 |

关键约束：

- **R1 的 `credential_commitment` 一律更名 `parent_delegation_digest`**，避免与 PI2 混淆。
- Agent Commitment 的输入必须是 **`zkp_subject_id`**，不是 Web `agent_id`；两者字符串不同会得到不同 Fr，禁止互换（§3.12）。
- Parent Agent Commitment 必须使用 `P2_5_1_AGENT_COMMIT_V1`，与 `runtime_commitments.terminal_exec_agent_commit` 及 Rust `agent_commit` 完全一致（`runtime_commitments.py:106-126`；`p2_5_1_b3_groth16_spike/src/native.rs:80-86`）。
- Child Agent Commitment 必须是 Child 的 Agent Commitment，而不是 Child Credential Commitment；二者不可互换。
- **禁止**把 `parent_delegation_digest` 当作 PI2、PI7 或 PI16 比较。
- 不引入新的承诺算法；Poseidon 参数由现有电路 crate 定义，Host 若需重算必须复用同一实现（`P-1`）。

### 3.11 [R2][R3] Web 字符串与电路枚举的真实边界

| 电路事实 | 证据 | 状态 |
|---|---|---|
| `OP_UNIVERSE = 2`、`TARGET_UNIVERSE = 3`、`ROLE_UNIVERSE = 2` 是**位集合长度**，不是标量 ID 的区间长度 | `native.rs:20-22` | SOURCE_VERIFIED |
| **实际 `op` 标量值 = `{1, 2}`**，约束为 `op = 1 + op_bit`，`op_bit ∈ {0,1}` | `circuit.rs:953-955` | SOURCE_VERIFIED |
| **实际 `target` 标量值 = `{1, 2, 3}`**，约束为 `target = 1 + b0 + 2*b1`，且 `b0*b1 = 0` | `circuit.rs:957-967` | SOURCE_VERIFIED |
| **实际 `role_id` = `{0, 1}`**；`ROLE_ANALYZE_BIT=0`、`ROLE_EXECUTE_BIT=1` | `circuit.rs:969-971`；`native.rs:24-25` | SOURCE_VERIFIED |
| Scope 成员掩码索引 = **值 − 1**（op=1→bit0、op=2→bit1；target=1→bit0、2→bit1、3→bit2；role 0/1→bit0/bit1） | `circuit.rs:973-991` | SOURCE_VERIFIED |
| Scope 子集约束 `child ⊆ parent` | `circuit.rs:234-237` | SOURCE_VERIFIED |
| 仓库中**没有** op/target 字符串到标量 ID 的标签映射 | Fixture / Native / 测试 / Web Task 全量检索无映射表 | SOURCE_VERIFIED |
| Web Task 的 `op` / `target` / `role` 是任意字符串（role 可 null） | `web/server.py:469-481`；`web/store.py:47-64` | SOURCE_VERIFIED |
| Task 的 op/target/role **没有**进入 Gate 的 4 个 terminal binding | `agent_runtime.py:178-194` | SOURCE_VERIFIED |

三个不同概念（禁止混用）：

```text
Tool Name        = 运行时工具标识（例如 invoice_review），由本地 Tool Registry 解释
Web Task.op      = HTTP 字符串，长度与取值不受电路约束
Circuit op_id    = 标量 {1,2}，由零知识 witness 提供，用于掩码成员检查
```

结论：

- 当前 **Web Task 上下文与 Proof 内 Task 上下文并未完整绑定**；只有 arguments / cost / exec-agent / resource 四项被绑定。不得默认两者相同。
- ParentDelegation 的 Scope 在 v1 **只做 Host-side trusted enforcement**，本身没有被直接电路化。
- op/target 字符串 ↔ 标量 ID 的正式映射在源码中不存在 → `P-3` 仍为 `PRE_IMPLEMENTATION_BLOCKER`（见 §9.2）。

### 3.12 [R4] Agent 身份四元映射的源码事实

| 标识 | 定义 | 源码证据 | 状态 |
|---|---|---|---|
| `agent_id` | Web `agents.id` / Registry 主键，规范 UUID | Web 生成 `web/server.py:383`；表定义 `web/store.py:21-30` | SOURCE_VERIFIED |
| `zkp_subject_id` | R_auth / Execution Grant 的主体字符串 | `RuntimeProfile.subject_id`（`web/runtime_execution.py:186-187,247-249`）；Execution Grant `subject_id`（`:302-320`） | SOURCE_VERIFIED |
| `agent_commitment` | `AgentCommit(zkp_subject_id)` 的 Fr，32B BE | `runtime_commitments.py:106-126`；Rust `native.rs:54-60` | SOURCE_VERIFIED |
| `key_id` | Parent 公钥在该 Agent 名下的标识 | 设计新增；现有 Web 无此字段 | PROPOSED |

关键源码事实：

1. `RuntimeProfile.agent_id` 与 `subject_id` 是两个独立字段，均必填非空（`web/runtime_execution.py:186-187,213-220,247-249`）。
2. `lease.subject_id == profile.subject_id`（`web/runtime_execution.py:286-287`）；Executor Authorization 要求 `execution.subject_id == online.subject_id`（`executor_authorization.py:91-107`，关键行 `:98`）。这只证明两份 Grant 的主体一致，**不证明**与 Web `agent_id` 一致。
3. `terminal_exec_agent_commit(subject_id)` 明确接收 Execution Grant 的 `subject_id`，不是 `agent_id`（`runtime_commitments.py:118-126`；`agent_runtime.py:309-317,182`）。
4. R_auth 的 `agent_commit` 只把字符串 label 映射为 Fr（`native.rs:54-60`）；Native 测试用 `agent-{i}` 构造标签（`native.rs:878`），该标签没有生产语义。
5. PI16 是终端 credential 的 `subject_agent_commit`（`native.rs:501-503`；`circuit.rs:1091-1109`）；PI7 是终端 credential 前一跳的 `subject_agent_commit`（`native.rs:505-509`；`circuit.rs:908-915,935`）。
6. 仓库中没有任何代码校验 `Web.agents.agent_commitment == AgentCommit(profile.subject_id)`。

结论：v1 必须由 Registry 的 `AgentRecord` 固定 `agent_id ↔ zkp_subject_id ↔ agent_commitment`，Runtime 只能消费该映射；**不得**用 Web `agent_id` 现算 Commitment，也不得信任 HTTP 客户端提交的 `agent_commitment`。

---

## 4. 四种方案比较（R1 结论保留）

### Option A — 仅 Circuit-Level Multi-Agent

- 电路只证明内部一致的凭据链，`parent_agent_commit` 是证明者自选 witness；Runtime 与 Web Delegation 完全脱钩（`web/runtime_execution.py:404-422`）。
- 无法回答"真实 Parent 是否同意"。作为对照基线，不满足系统目标。

### Option B — 独立 ParentDelegation 签名凭证（推荐）

- Parent 私钥签署独立信封；Runtime 通过独立 Registry 验签，并把结果绑定到 PI1 / PI2 / PI7 / PI16。
- 需回答公钥注册、轮换、撤销；**Web CRUD 不作为信任根**。
- 不改 Grant v2、不改电路、不重新 Setup。

### Option C — 扩展现有 Execution Grant v2 语义

- 给 `parent_authorization_digest` 追加"真实凭证 commitment"语义，等于改变冻结字段含义。
- Issuer 被迫成为 Parent 授权真实性担保方；影响 Executor Authorization 的 `execution_grant_digest` 与缓存。
- 若坚持，必须升版本并迁移全部 Fixture；不得静默修改。
- 结论：不采用。

### Option D — 仅将 Parent 身份和 Scope 固定在 Runtime Profile

- 只是部署配置，任何能改 Profile 的人都能改"Parent"；不是 Parent 本人签署的授权。
- 可作为辅助部署约束，**不得称为 Parent Authorization**。

### 推荐

Option B。理由同 R1：唯一能在冻结电路与 Grant v2 的前提下，把"Parent 真实同意"变成 Runtime 可验证事实。

---

## 5. [R2] 推荐架构

```text
Deployment Trust Infrastructure
  ├── Parent Key Registry（Registry Authority 签名，独立 Domain）
  ├── Root Authorization Anchor（Root Authority 签名，独立于 Registry Authority）
  └── Revocation（Registry Authority 或 Parent 签名）

Parent (Ed25519 key registered in Registry)
  └── signs ParentDelegation Envelope
          │  (child_terminal_credential_commitment 等全部字段)
          ▼
Child Task (assigned_agent_id = Child, delegation_id 唯一)
          │
          ▼
Runtime（Proof Gate 之前）
  1 Task Lookup
  2 Delegation Resolution
  3 Registry Verification（含 revision / freshness）
  4 Parent Signature Verification
  5 Validity / Revocation（not_before / expires_at / key 状态）
  6 Parent + Child Identity Binding（PI7 / PI16 目标）
  7 Task Scope / Cost Check（Host-side）
  8 PI1 / PI2 / PI7 Trusted Binding（Host-side）
  9 Existing 4 Terminal Binding Checks
 10 Official Rust Proof CLI
 11 Coordinator Budget Admission
 12 Executor Dispatch
 13 Audit
```

原则：

- Registry 只证明密钥归属；授权只来自信封签名。
- PI1 只来自部署 Anchor，绝不从 Proof 或信封"自证"。
- PI2 只与 Parent 签署的 terminal credential commitment 比较，绝不与 Envelope Digest 比较。
- 所有失败均在 CLI / 预算 / Dispatch 之前。

---

## 6. ParentDelegation Envelope 规范（PROPOSED）

### 6.1 身份与信任根

| 标识 | 定义 | 约束 |
|---|---|---|
| `agent_id` | Web / Registry 的 Agent 主键，规范 UUID | Registry `agents[]` 唯一；**不是** Commitment 输入 |
| `zkp_subject_id` | R_auth / Execution Grant 的主体字符串 | UTF-8，1–256 字节；同一 revision 内只映射一个 `agent_id` |
| `agent_commitment` | `AgentCommit(zkp_subject_id)` 的 Fr，32B BE | 必须可由 `zkp_subject_id` 重算相等 |
| `key_id` | Parent 公钥在该 Agent 名下的标识 | 同一 Agent 内唯一；不同 Agent 可重复 |

```text
AgentRecord = {
  agent_id,            // 规范 UUID
  zkp_subject_id,      // UTF-8 主体标识
  agent_commitment     // AgentCommit(zkp_subject_id)
}
```

规则：

1. `AgentCommit(zkp_subject_id) == agent_commitment`；不成立则整份 Registry 拒绝：`AGENT_SUBJECT_MISMATCH`。
2. 同一 `agent_id` 在一个 Registry revision 内只能对应一个 `zkp_subject_id` 和一个 `agent_commitment`；重复或冲突整份拒绝。
3. 同一 Agent 可拥有多个 Parent Signing Key，但这些 Key 必须指向同一个 `AgentRecord`；Key 记录不携带独立的 subject 或 commitment。
4. `Task.assigned_agent_id` 只用于查找 `AgentRecord` 与 Runtime Profile，**不得**直接计算 Commitment。
5. Parent 身份由 `(AgentRecord, key_id)` 共同确定：AgentRecord 决定主体，`key_id` 决定签名公钥。
6. 只有 Registry Authority 可登记；Web `POST /agents` 与客户端提交的 `agent_commitment` 无权进入信任链。

#### [R4] PI7 / PI16 Runtime 绑定检查

**PI16（Child）**：

```text
Task.assigned_agent_id            == Registry.AgentRecord.agent_id
RuntimeProfile.agent_id           == Registry.AgentRecord.agent_id
RuntimeProfile.subject_id         == Registry.AgentRecord.zkp_subject_id
OnlineLeaseGrant.subject_id       == Registry.AgentRecord.zkp_subject_id
ExecutionGrant.subject_id         == Registry.AgentRecord.zkp_subject_id
PI16                              == Registry.AgentRecord.agent_commitment
```

**PI7（Direct Parent）**：

```text
ParentDelegation.parent_agent_id          == Registry.AgentRecord.agent_id
ParentDelegation.parent_agent_commitment  == Registry.AgentRecord.agent_commitment
PI7                                       == Registry.AgentRecord.agent_commitment
```

Parent Key Registry 验证的是三件不同的事，不能互相替代：

1. Parent Agent 的身份映射（`agent_id ↔ zkp_subject_id ↔ agent_commitment`）。
2. Parent Key 对该 Agent 身份的登记归属（`(agent_id, key_id) → public_key`）。
3. Parent Signature 对指定 Delegation 的真实授权。

`PI7` 是终端 Credential 的 Direct Parent Subject Commitment，`PI16` 是终端 Credential 的 Subject Commitment；两者不能只因 Agent ID 字符串相同就认为绑定成立。

### 6.2 字段表（R2 修订）

签名覆盖字段 3–25，共 **23** 个；`parent_signature` 不参与签名。

| # | 字段 | 类型 | 必填 | 规范化 | 进签名 | 进 Digest | 对应 PI | 持久化 |
|---|---|---|---|---|---|---|---|---|
| 1 | `domain` | string | 是 | `P2_5_1_PARENT_DELEGATION_V1` | 前缀 | 前缀 | — | wire |
| 2 | `schema_version` | u32 | 是 | 1 | 是 | 是 | — | wire |
| 3 | `delegation_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 4 | `delegation_serial` | 16B | 是 | lowercase hex 32 | 是 | 是 | — | DB UNIQUE |
| 5 | `parent_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 6 | `parent_agent_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | PI7 目标 | DB |
| 7 | `parent_key_id` | string | 是 | ≤128 | 是 | 是 | — | DB |
| 8 | `child_agent_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 9 | `child_agent_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | PI16 目标 | DB |
| 10 | `child_terminal_credential_commitment` | Fr | 是 | BE hex 64 | 是 | 是 | **PI2** | DB |
| 11 | `root_id` | UUID | 是 | 小写规范 | 是 | 是 | — | DB |
| 12 | `root_authorization_commit` | Fr | 是 | BE hex 64 | 是 | 是 | PI1 目标 | DB |
| 13 | `scope` | object | 是 | §6.3 | 是 | 是 | — | DB |
| 14 | `tool_name` | string | 是 | ≤128 | 是 | 是 | — | DB |
| 15 | `tool_schema_hash` | `sha256:<64hex>` | 是 | 小写 | 是 | 是 | — | DB |
| 16 | `policy_version` | u64 | 是 | 1 | 是 | 是 | 电路常量 | DB |
| 17 | `path_depth` | u64 | 是 | v1 = 1 | 是 | 是 | 电路 | DB |
| 18 | `max_depth` | u64 | 是 | v1 = 1（拒绝 >1） | 是 | 是 | 电路 | DB |
| 19 | `remaining_depth` | u64 | 是 | v1 = 0 | 是 | 是 | 电路 | DB |
| 20 | `cost_cap` | u64 | 是 | ≥1，单次调用 | 是 | 是 | 电路（single_op） | DB |
| 21 | `issued_at` | u64 | 是 | Unix 秒 | 是 | 是 | — | DB |
| 22 | `not_before` | u64 | 是 | Unix 秒 | 是 | 是 | — | DB |
| 23 | `expires_at` | u64 | 是 | > not_before | 是 | 是 | 电路（expiry） | DB |
| 24 | `credential_nonce` | 16B | 是 | lowercase hex 32 | 是 | 是 | — | DB |
| 25 | `signature_algorithm` | string | 是 | `ed25519` | 是 | 是 | — | DB |
| 26 | `parent_signature` | 64B | 是 | base64 | **否** | **否** | — | wire |

R4 澄清：字段 17–19 同时出现在 Envelope 与电路 witness 中，但 Envelope 只是 Parent 签署的**授权策略**；v1 仅接受 `1 / 1 / 0`，Runtime 不执行 1–4 链验证（见 §10.1）。

### 6.3 Scope 规范化

```text
scope = {
  "op":       sorted unique UTF-8 strings,
  "target":   sorted unique UTF-8 strings,
  "resource": sorted unique UTF-8 strings,
  "role":     sorted unique UTF-8 strings | null
}
```

- `role = null`：`0x00` 标签；否则 `0x01 || 列表`。
- `role = []` 非法；`op/target/resource` 空列表非法（父授权必须有明确集合）。
- 字符串必须是 UTF-8，按原始字节升序，重复即拒绝；不做 Unicode 归一化。

### 6.4 [R2] 签名消息编码（固定顺序 Canonical Binary Encoding）

**不再使用"字段数 + 带 ID 的 TLV"**。R2 采用**固定顺序、类型已知**的编码：

```text
signed_message =
    ASCII("P2_5_1_PARENT_DELEGATION_V1")
 || 0x00
 || u32le(1)                    // schema_version
 || F3 || F4 || ... || F25      // 严格按上表顺序，无字段 ID、无字段计数
```

编码规则：

| 类型 | 编码 |
|---|---|
| UUID / string | `u32le(len(utf8)) || utf8` |
| u64 | `u64le`，必须 < 2^64 |
| 16B nonce / serial | `u32le(16) || 16 bytes`（固定长度亦保留前缀，便于审计） |
| Fr | `u32le(32) || 32 bytes`，big-endian 规范编码，数值必须 < Fr 模数 |
| scope | `u32le(4)` 之后依次编码 op / target / resource / role；role 为 `0x00` 或 `0x01 || list` |
| list | `u32le(count) || 元素`（count ≤ 1024） |

容器（持久化与传输的完整 wire）：

```text
wire = u32le(len(signed_message)) || signed_message || 64-byte signature
```

- 签名算法：Ed25519。
- 编解码必须是**同一实现**；验签前禁止"解析成 JSON 再序列化"。
- 解码器必须拒绝：尾部多余字节、长度前缀溢出、`signed_message` 长度不符、列表未排序/重复、非法 UTF-8、非规范 Fr、域/Schema 不符、字段级类型错误。
- 不做 Unicode 归一化；ID 必须与 Registry 字节级一致。

### 6.5 [R2] ParentDelegation Digest

```text
parent_delegation_digest =
    sha256( ASCII("P2_5_1_PARENT_DELEGATION_DIGEST_V1") || 0x00 || signed_message )
```

- 32 字节小写 hex（64 字符）。
- **只用于存储、索引与幂等**；不是 Fr，不进入任何 PI 比较。
- 与 `child_terminal_credential_commitment`（PI2）没有任何替换关系。

### 6.6 [R2] 持久化

推荐表 `parent_delegation_credentials`：

| 列 | 类型 | 说明 |
|---|---|---|
| `delegation_id` | TEXT PK | 信封字段 |
| `delegation_serial` | TEXT UNIQUE | 唯一 |
| `credential_wire` | BLOB | **完整 wire**（长度 + signed_message + signature），验签直接用它 |
| `parent_delegation_digest` | TEXT | §6.5 |
| `child_terminal_credential_commitment` | TEXT | PI2 目标值 |
| `received_at` | TEXT | 接收时间（非协议时间） |

- 可选保存 `credential_json` 仅作展示；**绝不能用它重建签名输入**。
- 验签必须从 `credential_wire` 解析出 `signed_message` 原字节。
- Web `delegations` 表保留为展示层，其 `status` 不构成授权状态。

---

## 7. [R2] Parent Key Registry 与信任模型

### 7.1 [R3][R4] Registry 文档与精确签名编码

R3 **不采用** "canonical JSON"（避免 RFC 8785 实现分歧），改用与 Envelope 同风格的**固定顺序 Canonical Binary Encoding**：

```text
registry_signed_bytes =
    ASCII("P2_5_1_PARENT_KEY_REGISTRY_V1") || 0x00
 || u32le(schema_version = 1)
 || u64le(registry_revision)
 || TLV(str, authority_key_id)
 || u64le(issued_at)
 || u64le(valid_until)
 || u32le(agent_count)
 || agent[0] ... agent[agent_count-1]
 || u32le(key_count)
 || key[0] ... key[key_count-1]
 || u32le(revocation_count)
 || revocation[0] ... revocation[revocation_count-1]

agent =
    TLV(str, agent_id)              // 规范 UUID
 || TLV(str, zkp_subject_id)        // UTF-8，1–256 字节
 || 32 bytes agent_commitment       // AgentCommit(zkp_subject_id)，canonical Fr，big-endian

key =
    TLV(str, agent_id)              // 必须命中 agents[]
 || TLV(str, key_id)                // UTF-8，1–128 字节
 || 32 bytes public_key             // Ed25519 raw public key
 || u64le(not_before)
 || u64le(not_after)
 || status_byte                     // 0x00 = null, 0x01 || u64le(revoked_at) = revoked

revocation =
    TLV(str, parent_agent_id)        // 撤销主体
 || TLV(str, parent_key_id)
 || 16 bytes delegation_serial
 || u64le(revoked_at)
 || TLV(str, reason)                // 可为空字符串

registry_digest = sha256( ASCII("P2_5_1_PARENT_KEY_REGISTRY_DIGEST_V1") || 0x00 || registry_signed_bytes )
```

冻结规则：

| 规则 | 定义 |
|---|---|
| 字段顺序 | 上述顺序固定，无字段 ID、无字段计数以外的元数据 |
| 整数 | 一律 `u64le`；`revision`、时间戳、计数禁止负数；计数使用 `u32le` |
| UTF-8 | 合法 UTF-8，不做 Unicode 归一化；按原始字节比较 |
| null / 缺失 | 仅 `revoked_at` 允许 null（status byte 0x00）；其余字段缺失即拒绝 |
| 列表排序 | `agents` 按 `agent_id` 原始字节升序；`keys` 按 `(agent_id, key_id)` 升序；`revocations` 按 `(parent_agent_id, parent_key_id, delegation_serial)` 升序 |
| 重复 | 同一 `agent_id`、同一 `zkp_subject_id`、同一 `(agent_id,key_id)`、同一 `(agent_id,public_key)` 或同一撤销目标重复出现 → 整份文档拒绝 |
| 身份一致性 | 每个 agent 必须满足 `AgentCommit(zkp_subject_id) == agent_commitment`，否则 `AGENT_SUBJECT_MISMATCH` |
| 引用完整性 | 每个 `key.agent_id` 必须命中 `agents[]`，否则 `PARENT_KEY_UNKNOWN` |
| 公钥唯一 | 同一个 32 字节公钥不得登记给两个不同 `agent_id`，否则 `PARENT_KEY_REUSED` |
| Domain | 已作为前缀进入签名消息，不能省略 |
| Signature | `signature_b64` **不参与** `registry_signed_bytes`；容器为 `u32le(len) || signed_bytes || 64B signature` |
| 解码拒绝 | 尾部多余字节、长度溢出、非规范 Fr、非法 UTF-8、列表未排序/重复、schema/domain 不符 |

**Registry Key 查找键（R4 冻结）**：

```text
RegistryKeyLookup = (parent_agent_id, parent_key_id)
```

- 不同 Agent 可以有相同的 `key_id`；同一 Agent 内 `key_id` 唯一。
- ParentDelegation 必须同时携带 `parent_agent_id` 与 `parent_key_id`；所有验签、撤销与新鲜度查找均使用复合键。
- 禁止只用 `key_id` 做全局查找；若实现无法用复合键唯一确定公钥，必须拒绝：`PARENT_KEY_LOOKUP_AMBIGUOUS`。
- 不能从信封之外的 HTTP 请求字段推断 Parent。

Registry Authority 公钥指纹离线固定在 Runtime 配置；文档中不携带"信任自己"的材料。

> 可选 JSON 视图仅供展示，**不得**用于重建签名消息。验签必须使用原始 `registry_signed_bytes`。

### 7.2 [R3][R4.1] 登记授权流程与 PoP 精确编码

登记数据模型（R4.1 冻结）：

```text
AgentRecord = {
  agent_id, zkp_subject_id, agent_commitment
}

KeyRecord = {
  agent_id, key_id, public_key, not_before, not_after, revoked_at
}
```

登记流程：

1. Registry Authority 先通过组织或 IAM 流程确认 Agent 身份。
2. 建立 `AgentRecord`，包含 `agent_id` 与 `zkp_subject_id`。
3. 独立计算 `AgentCommit(zkp_subject_id)`；若结果不等于提交的 `agent_commitment`，整份登记拒绝：`AGENT_SUBJECT_MISMATCH`。
4. 为该 Agent 登记独立 `KeyRecord`；`KeyRecord` 通过 `agent_id` 关联 `AgentRecord`。
5. 登记时必须提供 **Parent Key Proof of Possession**，签名消息为固定顺序二进制：

```text
pop_signed_bytes =
    ASCII("P2_5_1_PARENT_KEY_POP_V1") || 0x00
 || u32le(schema_version = 1)
 || TLV(str, agent_id)          // u32le(len) || utf8
 || TLV(str, key_id)            // u32le(len) || utf8
 || 32 bytes public_key         // Ed25519 raw public key, 固定长度
```

- 禁止把 `agent_id || key_id || public_key` 直接无长度前缀拼接。
- `key_id` 长度上限 128 字节；`agent_id` 必须是规范 UUID 字符串。
- PoP 只证明申请者持有私钥，**不证明身份真实性**；身份真实性仍由 Registry Authority 的登记行为背书。
- PoP 的 `agent_id` 必须命中同一 revision 的 `agents[]`；新登记的 Key 继承该 AgentRecord 的 `zkp_subject_id` 与 `agent_commitment`。
- 同一 `agent_id` 在同一 revision 内不得通过新增 Key 改指不同 Subject / Commitment；冲突整份拒绝：`AGENT_SUBJECT_MISMATCH`。
- `key_id` 只在 `agent_id` 名下唯一；跨 Agent 允许同名，查找必须使用 §7.1 的复合键。
6. Registry Authority 对完整 Registry 文档签名并发布新 revision；Runtime 只接受其签名。
7. PoP 编码歧义（同一字节串对应多种字段切分）视为 `POP_ENCODING_AMBIGUOUS`，整份登记拒绝。

登记语义边界（冻结）：

- PoP 证明 Key 持有者控制对应私钥；PoP 本身不证明 Agent 身份真实性。
- Agent 身份与 ZKP Subject 的对应关系由 Registry Authority 的登记行为背书。
- 同一 Agent 的多个 Key 不允许各自声明不同 `zkp_subject_id`。
- Web HTTP 客户端提交的 `agent_commitment` 不作为信任来源。
- PoP 签名消息字段保持 `agent_id` / `key_id` / `public_key`，本轮不扩展。

### 7.3 Runtime 信任与新鲜度（关闭 O-2）

1. **revision 持久化**：`runtime_state/registry_revision.json` 记录 `{revision, digest, accepted_at}`；接受新文档前先原子写入并 fsync。
2. **回滚保护**：启动时加载已持久化最大 revision；拒绝 `revision < persisted`；拒绝 `revision == persisted` 但 `digest` 不同。
3. **有效期**：`issued_at <= now < valid_until`；`now >= valid_until` → `REGISTRY_STALE`。
4. **最大陈旧度**：`now - issued_at <= MAX_REGISTRY_AGE`（v1 = 300 秒）；超限 fail closed。
5. **文件 mtime 只作为重载提示**，绝不作为版本或撤销证明。
6. **缓存上限**：v1 每次 authorize 重载 Registry；若实现缓存，撤销传播上界 = `MAX_REGISTRY_AGE`（≤ 300 秒），并在 Audit 记录所用 revision。
7. **旧文件恢复 / 同 revision 不同内容**：由 §7.3.2 拒绝。
8. **Authority Key 轮换**：pin 文件同时保留新旧 Authority 公钥；双签窗口内新旧签名均可接受；旧键 `not_after` 后拒绝。

### 7.4 [R3][R4][R4.1] 撤销消息与单调撤销

谁有权发布：**Registry Authority**（权威签名）或**该 Delegation 的 Parent**（用 Registry 已登记键签名）。

Parent 直接提交的撤销消息（固定顺序二进制）：

```text
revocation_signed_bytes =
    ASCII("P2_5_1_PARENT_DELEGATION_REVOCATION_V1") || 0x00
 || u32le(schema_version = 1)
 || TLV(str, parent_agent_id)
 || TLV(str, parent_key_id)
 || 16 bytes delegation_serial
 || u64le(revoked_at)
```

- 容器：`u32le(len) || signed_bytes || 64B signature`。
- 不接受无长度前缀的字符串拼接；字段顺序与长度编码冻结。
- Runtime 用 `RegistryKeyLookup(parent_agent_id, parent_key_id)` 命中的公钥验签，写入本地撤销表，立即生效。
- 撤销记录必须与被撤销的 Delegation 逐项核对：

```text
credential.parent_agent_id  == revocation.parent_agent_id
credential.parent_key_id    == revocation.parent_key_id
credential.delegation_serial == revocation.delegation_serial
```

不匹配时拒绝撤销请求：`REVOCATION_PRINCIPAL_MISMATCH`；**不得**把某个 Agent 的 Key 当作另一个 Agent 的签名身份。

- Registry 文档撤销列表中的每一项同样必须携带 `parent_agent_id` 与 `parent_key_id`；同一 `(parent_agent_id, parent_key_id, delegation_serial)` 只能出现一次。

#### [R4.1] 两类撤销主体（冻结）

| 类型 | 表示位置 | 目标 | 作用范围 |
|---|---|---|---|
| Delegation Serial 撤销 | 本地撤销表 / Registry `revocations[]` | 指定 `delegation_serial` | **仅该 Delegation**；不影响同一 Key 签发的其他 Delegation |
| Parent Key 撤销 | Registry `keys[].revoked_at` | 复合键 `(parent_agent_id, parent_key_id)` | 该 Key 签发的**全部** Delegation；同一 Agent 的其他 Key 不受影响 |

- Parent 签名的 Serial 撤销消息只能撤销单个 Serial，**不得**解释为 Key 级撤销。
- Key 级撤销必须通过 Registry Authority 签名的 Registry 文档更新表达。
- 两类撤销状态互不替代：Key 撤销使该 Key 的全部 Delegation 失效；Serial 撤销只使指定 Serial 失效。

#### [R4.1] Key 到期与撤销的判定

```text
now >= key.not_after   => PARENT_KEY_EXPIRED
now >= key.revoked_at  => PARENT_KEY_REVOKED
```

Key 到期或撤销后，即使 ParentDelegation 自身 `expires_at` 仍在未来，也必须拒绝执行。若 `revoked_at` 晚于当前时间，则按计划撤销语义，在到达该时间前仍有效。

单调撤销规则（冻结）：

1. 同一 `delegation_serial` 一经撤销，后续任何 revision **不得删除**该撤销项；缺失即视为回滚，整份 Registry 拒绝（`REVOCATION_ROLLBACK`）。
2. 已撤销的 Key 不能通过 `revoked_at = null` 恢复；`revoked_at` 只能从 null → 时间戳，或保持。
3. 重新授权必须使用**新 `key_id` 或新 `delegation_serial`**，不得复用已撤销对象。
4. **Key 撤销与 Delegation Serial 撤销是不同状态**：
   - Key 撤销（Registry `keys[].revoked_at`）使该 Key 签发的**全部** Delegation 无效；
   - Delegation 撤销只使指定 `delegation_serial` 无效；
   - 同一 Agent 的不同 Key 之间撤销状态互不继承；
   - v1 不定义 Agent 级撤销；若未来需要，必须单独规范（`OPEN_DECISION O-11`）。
5. 合并规则：本地撤销表与 Registry 撤销列表取**并集**，同一 `(parent_agent_id, parent_key_id, delegation_serial)` 取最大 `revoked_at`；本地记录不能被 Registry 覆盖删除。
6. 传播边界：Registry 路径 ≤ `MAX_REGISTRY_AGE`（300 秒）；Parent 直接提交路径在 Runtime 收到即生效。多 Runtime 节点之间不保证实时一致，每个节点必须独立执行上述合并规则。
7. 撤销记录持久化到独立的 `revocations.sqlite3`，与 revision 文件同目录，重启后继续生效。

### 7.5 [R3] 安全边界与回滚威胁

- Registry 被攻破 ⇒ 攻击者可登记自己的键。这是与现有 Issuer 同级的部署信任假设，必须在论文显式声明。
- Registry 不证明授权；没有 Parent 签名仍然没有授权。
- Web CRUD、`public_key_ref`、客户端 `agent_commitment` 永不进入信任链。

回滚威胁边界（必须显式承认）：

| 威胁 | v1 能力 | 处理 |
|---|---|---|
| 服务重启后加载旧 revision 文件 | 可防 | 持久化 `registry_revision.json`，拒绝 `< persisted` 或同 revision 不同 digest |
| 只替换 Registry 文件、保留 revision 状态 | 可防 | 同上 |
| 整个 state directory（含 revision 文件与撤销表）被快照回滚 | **不可自动防** | v1 信任假设：state directory 具有完整性保护，备份/恢复必须与 revision 同步；否则需外置单调计数器或可信日志（`OPEN_DECISION O-9`） |
| 备份恢复把撤销表也回滚 | **不可自动防** | 依赖运维流程；论文必须声明该信任假设 |

`registry_revision.json` 必须原子写入（临时文件 + fsync + rename），启动时先加载再接受任何请求。

### 7.6 [R3] Root Authorization Anchor 规范

#### 7.6.1 Anchor Document

```text
anchor_signed_bytes =
    ASCII("P2_5_1_ROOT_AUTHORIZATION_ANCHOR_V1") || 0x00
 || u32le(schema_version = 1)
 || TLV(str, root_id)                       // 规范 UUID
 || 32 bytes root_authorization_commit      // canonical Fr, big-endian
 || TLV(str, root_authority_key_id)
 || u64le(revision)
 || u64le(issued_at)
 || u64le(not_before)
 || u64le(expires_at)

anchor_wire = u32le(len) || anchor_signed_bytes || 64B signature
anchor_digest = sha256( ASCII("P2_5_1_ROOT_ANCHOR_DIGEST_V1") || 0x00 || anchor_signed_bytes )
```

规则：

1. **签名消息**：上述固定顺序编码，无字段 ID、无字段计数。
2. **Canonical Encoding**：与 Envelope / Registry 相同的 TLV 与 Fr 规则。
3. **公钥信任来源**：Root Authority 公钥指纹**离线**固定在 Runtime 配置，与 Registry Authority 指纹**分开配置**。
4. **独立性**：Root Authority 与 Parent Key Registry Authority 必须是两个不同的 Key ID；可以同一运维团队持有，但协议与配置必须分别授权、分别轮换、分别撤销。不得因部署方便合并为一个信任根。
5. **revision**：每个 `root_id` 独立单调递增；持久化到 `runtime_state/root_anchor_revision.json`；拒绝回退或同 revision 不同 digest。
6. **有效期与陈旧**：`not_before <= now < expires_at`；`now - issued_at <= MAX_ANCHOR_AGE`（v1 = 300 秒）；超限 `ROOT_ANCHOR_STALE`，fail closed。
7. **Key Rotation**：pin 文件同时保留新旧 Root Authority 公钥；双签窗口内均可接受；旧键 `not_after` 后拒绝。
8. **替换攻击拒绝**：签名、revision、有效期、`root_id` 唯一映射四者同时校验；任一不符即 `ROOT_ANCHOR_MISMATCH`。
9. **唯一映射**：一个 `root_id` 在任意时刻只能对应一个 `root_authorization_commit`；出现冲突条目整份文档拒绝（`ROOT_ANCHOR_CONFLICT`）。

#### 7.6.2 首个 Anchor 的生成与签署仪式

| 步骤 | 责任方 | 内容 |
|---|---|---|
| 1 | Root Authority（部署方） | 构造 Root Credential opening：`root_subject_agent_commit`、`root_scope`（含 blinding）、`root_delegation_state`（path=0, remaining=max, max=max, policy=1, cost_cap）、`root_issuer_commitment`、`root_epoch`、`root_nonce` |
| 2 | Root Authority | 用与电路一致的 Poseidon 实现计算 `root_authorization_commit`（`native.rs:458-469` 的同一算法） |
| 3 | 独立验证方 | 用第二个独立实现或既有 Rust Native Helper 重算并比对；不一致则中止 |
| 4 | Root Authority | 对 §7.6.1 `anchor_signed_bytes` 签名，生成 `anchor_wire` |
| 5 | Runtime 部署方 | 离线固定 Root Authority 公钥指纹；首次加载校验签名、revision=1、有效期、`root_id` 唯一性 |
| 6 | Runtime | 持久化 revision 与 digest；此后所有 PI1 比较均针对该 Anchor |

该仪式尚未执行，`root_authorization_commit` 的实际值不存在 → `P-2B` 仍为 `PRE_IMPLEMENTATION_BLOCKER`。协议格式已冻结 → `P-2A` **FIXED**。

---

## 8. Task / Delegation 绑定方式（PROPOSED）

| 方案 | 机制 | 歧义 | 评价 |
|---|---|---|---|
| A. 显式 `Task.delegation_id` | 创建时写入 | 无 | **推荐 v1** |
| B. 由父 Task 推导 | 查父 Task 的 assigned agent | 同一对 Parent/Child 多份凭证时歧义 | 辅助校验 |
| C. 请求体指定 | authorize body 增加字段 | 调用方可任意选择 | **禁止** |

约束：

1. `tasks.delegation_id TEXT` 新增；启用策略时必填、创建后不可变。
2. `task.assigned_agent_id == credential.child_agent_id == profile.agent_id`。
3. `credential.child_agent_commitment == registry[child].agent_commitment == PI16`。
4. `credential.parent_agent_commitment == registry[(parent_agent_id, parent_key_id)].agent_commitment == PI7`。
5. `registry[child].agent_commitment == AgentCommit(profile.subject_id)`；`profile.agent_id == Task.assigned_agent_id`。
6. 同一 Child 多份凭证时，仅 Task 显式引用的一份生效；运行时不得"自动搜索可用授权"。
7. `authorization_attempts.operation_id == Task.id == Coordinator operation_id == ExecutionGrant.operation_id`；该值在创建授权尝试时从 `Task.id` 初始化，之后不可变。恢复查询必须使用该持久化值，禁止重新生成 UUID 或从可变请求体重新推导。

---

## 9. Scope / Budget / Replay 语义

### 9.1 [R2] Role 语义

- `scope.role = null`：Parent 不限制角色。
- `scope.role` 非空：Task **必须**提供一个明确角色且属于该集合。
- `Task.role = null` **不得**绕过非空集合；v1 对 delegated task 直接拒绝 `role = null`（`ROLE_REQUIRED`）。
- 电路没有"无角色"编码：`role_id ∈ {0,1}` 且必须命中 selected role bit（`circuit.rs:969-991`）。因此 v1 delegated task 只接受 `"analyze"`（0）与 `"execute"`（1）。
- 若未来需要"无角色任务"，必须新增电路表示 → `OPEN_DECISION O-8`，v1 不支持。
- Web `role` 是任意字符串，当前无枚举校验；实现阶段必须在 Host 增加白名单，未知值 fail closed。

### 9.2 [R2][R3] Scope 映射边界（数值域已修正）

| Web 字段 | 电路概念 | 实际取值 | 映射 | 状态 |
|---|---|---|---|---|
| `Task.op` | `op_id`（标量） | **`{1,2}`** | 部署 `scope_label_registry`：`op_label → 1|2` | 标签未定义 → `P-3` |
| `Task.target` | `target_id`（标量） | **`{1,2,3}`** | 同上 | `P-3` |
| `Task.resource` | `resource_commit` = `P2_5_1_ID_V1` | Fr | 直接映射（`runtime_commitments.py:129-141`） | SOURCE_VERIFIED |
| `Task.role` | `role_id` | **`{0,1}`** | `analyze→0`、`execute→1`（`native.rs:24-25`） | SOURCE_VERIFIED |
| `tool_name` | 无直接电路字段 | 字符串 | 必须等于 `Task.op` 且命中 `allowed_tools` | Host-side |
| `tool_schema_hash` | 无电路字段 | `sha256:<hex>` | 与 Registry 中 tool schema 比对 | Host-side |

必须消除的三个误解：

1. `OP_UNIVERSE=2` / `TARGET_UNIVERSE=3` 是**位集合长度**，不是 `op_id ∈ [0,2)` / `target_id ∈ [0,3)` 的区间。
2. 实际 `op_id` 从 **1** 开始，实际 `target_id` 从 **1** 开始；掩码索引 = 值 − 1（`circuit.rs:973-986`）。
3. `Tool Name`、`Web Task.op`、电路 `op_id` 是三个不同概念；Tool Name 不能直接当作 `op_id`。

#### P-3 处理（仍为 PRE_IMPLEMENTATION_BLOCKER）

- 已复核 Fixture（`runtime_aligned_fixture_export.rs`）、Native 测试、Auth Scope Chain 测试、Web Task：**没有任何 op/target 字符串到标量 ID 的真实映射表**。
- 因此不得虚构 `invoice_review → 1` 之类的对应关系。
- 映射表必须由部署方以独立签名文档 `P2_5_1_SCOPE_LABEL_REGISTRY_V1` 提供，包含：`op_label → op_id ∈ {1,2}`、`target_label → target_id ∈ {1,2,3}`、`role_label → role_id ∈ {0,1}`、`mapping_revision`、`issued_at`、`valid_until`。
- 版本管理：单调 `mapping_revision` + Digest；与 Runtime 配置绑定；旧 revision 拒绝。
- 可信来源：部署 Scope Authority（可与 Registry Authority 分开授权）。
- fail-closed：未知标签、越界 ID、重复标签、映射缺失 → `SCOPE_ENUM_MISMATCH`，在 CLI 之前拒绝。

**ParentDelegation Scope 在 v1 是 Host-side trusted enforcement**，尚未电路化。Proof 内 Task 上下文与 Web Task 上下文只共享 4 个 terminal binding；不得默认完全一致（§3.11）。

### 9.3 Cost 语义（R1 保留）

`cost_cap` = **单次调用上限**（与 `single_op_cost_cap` 命名、`circuit.rs:599-605` 一致）。不存在"Delegation 剩余预算"；累计预算由 Coordinator 全局配额承担，与 Parent 单次上限正交。累计预算扩展为 `OPEN_DECISION O-3`。

### 9.4 [R2] 时间语义

```text
not_before <= now < expires_at          // 可用窗口，右开
issued_at  < expires_at                 // 签发必须早于失效
issued_at <= now + MAX_CLOCK_SKEW       // 允许小幅未来签发（v1: 60s）
registry.issued_at <= now < registry.valid_until
registry key.not_before <= delegation.issued_at < key.not_after
```

- `not_before`：实际生效时间；`now < not_before` → `CREDENTIAL_NOT_YET_VALID`。
- `expires_at`：严格排他上界；`now >= expires_at` → `CREDENTIAL_EXPIRED`。
- `issued_at` 允许未来时间，但不得超过 `MAX_CLOCK_SKEW`；超过 → `CREDENTIAL_ISSUED_IN_FUTURE`。
- Parent Key 有效期必须覆盖**签发时间** `issued_at`；Key 在 `now` 被撤销 → 拒绝（与签发时间无关）。
- Registry 时间戳与本机偏差：按 `MAX_CLOCK_SKEW` 容忍；`valid_until` 过期 fail closed。

#### [R3] Parent Key 有效期 / 撤销的统一规则

| 场景 | 规则 | 错误码 |
|---|---|---|
| Key 在签发时有效、之后到期 | **Key 到期即终止其全部 Delegation**；即使信封本身未过期，`now >= key.not_after` 仍拒绝 | `PARENT_KEY_EXPIRED` |
| Key 被撤销（`revoked_at <= now`） | 该 Key 签发的所有 Delegation **立即失效**，与签发时间无关 | `PARENT_KEY_REVOKED` |
| Key 轮换 | 新 Delegation 必须用新 `key_id`；旧 Delegation 在旧键 `not_after` 前可继续使用；超过则不迁移、不自动续签 | `PARENT_KEY_EXPIRED` |
| `revoked_at` 晚于当前时间 | 视为"计划撤销"，当前仍可用；`now >= revoked_at` 后拒绝 | `PARENT_KEY_REVOKED` |
| Key 的 `not_before > issued_at` | 签发时 Key 尚未生效 → 拒绝 | `PARENT_KEY_NOT_YET_VALID` |

即：**签发时 Key 必须有效，验证时 Key 也必须仍有效且未撤销**。选择该保守规则的原因：避免"短期 Key 签出长期授权"绕过轮换与撤销；代价是 Key 到期后必须重新签发 Delegation。

#### [R4.2] Parent Key 双时间检查（冻结）

**条件一：Delegation 签发时有效**

```text
key.not_before <= delegation.issued_at < key.not_after
```

- `delegation.issued_at < key.not_before` → `PARENT_KEY_NOT_YET_VALID`
- `delegation.issued_at >= key.not_after` → `PARENT_KEY_EXPIRED`

**条件二：Runtime 当前验证时有效**

```text
key.not_before <= now < key.not_after
```

- `now < key.not_before` → `PARENT_KEY_NOT_YET_VALID`
- `now >= key.not_after` → `PARENT_KEY_EXPIRED`

签发时有效不代表当前仍然有效；当前有效也不代表签发时有效。两个条件必须**独立检查**，不得相互替代。

#### [R4.2.1] Parent Signature 与 Key 校验的统一顺序（冻结）

```text
STEP 1 — Registry Trust
  验证 Registry Authority 签名、revision / freshness、信任锚。

STEP 2 — Untrusted Envelope Parsing
  解析 parent_agent_id、parent_key_id、delegation.issued_at、delegation_serial
  与验签所需字段；此时全部字段仍未认证。

STEP 3 — Compound Key Lookup
  使用 (parent_agent_id, parent_key_id) 在已验证 Registry 中查找 Parent Key；
  必须匹配 AgentRecord / KeyRecord 归属；禁止全局 key_id 查询。

STEP 4 — Parent Signature Verification
  使用步骤 3 得到的公钥，验证覆盖完整 ParentDelegation Envelope 的签名。

STEP 5 — Key Validity at Delegation Issuance
  key.not_before <= delegation.issued_at < key.not_after

STEP 6 — Key Validity at Runtime
  key.not_before <= now < key.not_after

STEP 7 — Revocation
  先 Parent Key 级撤销，后 Delegation Serial 级撤销。

STEP 8 — Authorization Bindings
  Parent / Child 身份映射、zkp_subject_id、Agent Commitment、Scope / Role、
  Credential 关系、PI2 / PI7 / PI16 及其余授权约束。
```

规则：

1. 步骤 1 必须先于步骤 3 对 Registry 内容的可信使用。
2. 步骤 2 的 Envelope 字段只是**不可信查询选择器**，不是可信身份、签发时间或 Delegation 标识。
3. 步骤 4 必须先于步骤 5–8；验签失败时不得把 `parent_agent_id`、`parent_key_id`、`delegation.issued_at`、`delegation_serial` 当作授权事实。
4. 步骤 5 与步骤 6 必须独立执行，不得互相替代。
5. 步骤 7 中 Key 撤销与 Serial 撤销分别检查，不得合并。
6. 步骤 1–7 的任一失败都必须发生在 CLI、Budget 与 Dispatch 之前。
7. 不得修改 Envelope 签名消息、规范编码字节序或新增 Envelope 字段。

### 9.5 [R3][R4][R4.1][R4.2] Replay / Exactly-once：崩溃窗口与 v1 保证

分布式链路：

```text
Web SQLite
  → Coordinator State
  → Budget Consumption
  → Executor Dispatch
  → Execution Result
```

#### 9.5.1 七个崩溃窗口

| # | 崩溃点 | 已知状态 | 是否可能重复消费/派发 | 可自动恢复 |
|---|---|---|---|---|
| W1 | Web 写入 RECEIVED 后崩溃 | Web 有 RECEIVED，预算未动 | 否 | 是（重试可继续） |
| W2 | Proof Gate 通过后、预算前崩溃 | Web 有 GATE_PASSED，预算未动 | 否 | 是（重试可继续） |
| W3 | Coordinator 扣减成功、Web 未更新 | Web 停在 `BUDGET_SUBMITTING`，预算可能已 +1 | **重试可能再次扣费** | 否（必须查询 Coordinator） |
| W4 | Executor 已执行、Web 未收到结果 | 预算已扣，工具可能已执行，Web 停在 `DISPATCH_SUBMITTING` / `DISPATCHED` | **重试可能重复派发** | 否（必须查询 Executor） |
| W5 | Web 已记录完成、客户端未收到 HTTP 响应 | Web 有 COMPLETED + 响应 | 否 | 是（重试返回存储响应） |
| W6 | 两个 Runtime 实例并发同一 Task | 两个实例同时进入 | **可能双扣/双派发** | 否（需分布式唯一约束） |
| W7 | 服务重启后收到相同请求 | 取决于持久状态 | 取决于 W3/W4 是否发生 | 部分 |

#### 9.5.2 Option A vs Option B

| 维度 | Option A：跨组件幂等（Exactly-once） | Option B：At-most-once |
|---|---|---|
| 核心 | 稳定 `authorization_id` 贯穿 Web / Coordinator / Executor | Web 侧状态机 + 不确定状态拒绝重试 |
| 要求 | 三组件都持久化 `authorization_id` 去重；下游提供状态查询；去重记录有保留期 | 仅 Web 持久化；Coordinator/Executor 不改 |
| 可否在本阶段冻结 | **否**：需要修改 Coordinator 与 Executor（当前冻结边界），且其现有幂等语义 `NOT_VERIFIED` | **是**：不触碰冻结组件 |
| 失败语义 | 重复请求返回同一预算回执与执行结果 | 不确定状态拒绝重试，可能"已扣预算但未完成执行" |
| 命名 | 可称 Exactly-once | **不得**称 Exactly-once |

**v1 选择：Option B（At-most-once）**。理由：审核要求不得仅声称 Coordinator/Executor 已有幂等；在不能修改冻结组件且无运行时证据的情况下，Option A 无法被证明。选择 B 并显式暴露不确定性窗口，优于虚假承诺。

#### 9.5.3 [R4][R4.1][R4.2] v1 状态机（含外部调用意图与副作用状态）

状态集：

```text
RECEIVED
GATE_PASSED
BUDGET_SUBMITTING
BUDGET_CONSUMED
DISPATCH_SUBMITTING
DISPATCHED
COMPLETED
FAILED_RETRYABLE
FAILED_TERMINAL
UNKNOWN
```

- `BUDGET_SUBMITTING`：已持久化"即将调用 Coordinator"，外部结果未知。
- `DISPATCH_SUBMITTING`：已持久化"即将派发 Executor"，外部结果未知。
- 所有状态与 `state_version` 一起持久化；任何转换必须比较预期旧状态。

#### [R4.2] 状态机与外部副作用证据是两个维度

状态机回答"当前授权流程进行到哪一步"；副作用证据回答"Coordinator 和 Executor 实际发生了什么"。两者必须分别保存。

| 字段 | 允许取值 | 初始值 |
|---|---|---|
| `budget_effect_status` | `NOT_ATTEMPTED` / `INTENT_RECORDED` / `CONFIRMED_APPLIED` / `CONFIRMED_NOT_APPLIED` / `UNKNOWN` | `NOT_ATTEMPTED` |
| `dispatch_effect_status` | 同上 | `NOT_ATTEMPTED` |

| 状态 | 含义 |
|---|---|
| `NOT_ATTEMPTED` | 尚未进入对应外部调用 |
| `INTENT_RECORDED` | 调用意图已持久化，外部结果尚未确认 |
| `CONFIRMED_APPLIED` | 已取得可信证据，确认外部副作用发生 |
| `CONFIRMED_NOT_APPLIED` | 已取得可信证据，确认外部副作用未发生 |
| `UNKNOWN` | 无法确定外部副作用是否发生 |

- `BUDGET_SUBMITTING` 对应预算操作意图；`DISPATCH_SUBMITTING` 对应 Dispatch 操作意图。
- 意图持久化**不等于**外部操作已经发生。
- 重启后发现某个意图状态，若无法确认外部操作是否完成，对应 effect status 转为 `UNKNOWN`。
- 不得仅凭 `state = FAILED_TERMINAL` 推断没有预算副作用；不得仅凭 `state = UNKNOWN` 丢弃此前已确认的预算扣费。

#### [R4.2.2] Dispatch Intent 的历史性（冻结）

当前 `dispatch_effect_status` 与"历史上是否曾经持久化过 Dispatch 意图"是两个不同事实。

一旦出现以下任一情况，即：

```text
dispatch_intent_ever_recorded = true
```

- 曾经持久化 `state = DISPATCH_SUBMITTING`；
- 追加式证据历史中存在 `effect_type = DISPATCH` 且 `effect_status = INTENT_RECORDED` 的记录。

规则：

1. 该历史事实可由追加式 `authorization_effect_evidence` 推导，不要求新增独立的数据库布尔列。
2. 重启把当前状态改为 `UNKNOWN` 时，不得丢失该历史事实。
3. 禁止仅凭当前 `dispatch_effect_status = UNKNOWN` 推断 Dispatch 从未发生。
4. 该历史事实只能从 false → true，不能反向重置。
5. 若 `dispatch_intent_ever_recorded = true`，任何恢复路径都不得直接回到 `BUDGET_CONSUMED`，也不得自动重新派发。

主路径：

```text
RECEIVED
   │ Gate passed
   ▼
GATE_PASSED
   │ Persist BUDGET_SUBMITTING
   ▼
BUDGET_SUBMITTING
   │ Authenticated budget success
   ▼
BUDGET_CONSUMED
   │ Persist DISPATCH_SUBMITTING
   ▼
DISPATCH_SUBMITTING
   │ Executor confirmed dispatch
   ▼
DISPATCHED
   │ Result received and persisted
   ▼
COMPLETED
```

失败与不确定分支（R4.1 冻结）：

```text
RECEIVED
  ├─ safe pre-effect failure ──► FAILED_RETRYABLE
  └─ Gate passed ──────────────► GATE_PASSED

GATE_PASSED
  ├─ safe pre-effect failure ──► FAILED_RETRYABLE
  └─ persist intent ──────────► BUDGET_SUBMITTING

BUDGET_SUBMITTING
  ├─ authenticated budget success ─────────► BUDGET_CONSUMED
  ├─ authenticated definite rejection
  │  with proof of no consumption ────────► FAILED_TERMINAL
  └─ timeout / crash / ambiguity ─────────► UNKNOWN

BUDGET_CONSUMED
  └─ persist dispatch intent ──────────────► DISPATCH_SUBMITTING

DISPATCH_SUBMITTING
  ├─ confirmed dispatch ───────────────────► DISPATCHED
  ├─ authenticated definite rejection
  │  with proof of no dispatch ───────────► FAILED_TERMINAL
  └─ timeout / crash / ambiguity ─────────► UNKNOWN

DISPATCHED
  ├─ confirmed complete result ────────────► COMPLETED
  └─ result ambiguity / loss ─────────────► UNKNOWN
```

规则（R4.1 冻结）：

1. 每次外部调用前必须先落盘意图状态，提交成功后才允许发出请求。
2. `BUDGET_SUBMITTING` 进入后，不允许转入 `FAILED_RETRYABLE`。
3. `DISPATCH_SUBMITTING` 进入后，不允许转入 `FAILED_RETRYABLE`。
4. Coordinator 返回明确拒绝且能证明**未消费**预算 → `FAILED_TERMINAL`；不得在当前 authorization 下自动重试。
5. Executor 返回明确拒绝且能证明**没有发生** Dispatch → `FAILED_TERMINAL`；不得在当前 authorization 下自动重试。
6. 无法证明外部操作是否发生 → `UNKNOWN`；`FAILED_TERMINAL` 与 `UNKNOWN` 均不得自动重试。
7. 只有 `RECEIVED` / `GATE_PASSED` 阶段，在尚未持久化任何外部调用意图时，才允许产生 `FAILED_RETRYABLE`。
8. 只有 `BUDGET_CONSUMED` 才允许进入 `DISPATCH_SUBMITTING`。

不得把明确拒绝与不确定响应混为一谈：

- 明确证明未发生外部副作用：`FAILED_TERMINAL`。
- 不能确认外部副作用是否发生：`UNKNOWN`。

#### 9.5.4 [R4][R4.1][R4.2] 外部操作意图与副作用证据的持久化顺序

**Coordinator 调用前：**

1. Web 开启 SQLite 写事务。
2. 通过 Compare-And-Swap 检查当前状态是 `GATE_PASSED`。
3. 写入 `BUDGET_SUBMITTING` 与 `budget_effect_status = INTENT_RECORDED`。
4. 提交事务，确保记录持久化。
5. 才允许发出 Coordinator 请求。

**Coordinator 返回后：**

- 收到明确、可信的预算成功结果 → `BUDGET_CONSUMED` + `budget_effect_status = CONFIRMED_APPLIED`，并保存成功证据。
- 收到明确、可信的拒绝且能证明**未消费**预算 → `FAILED_TERMINAL` + `budget_effect_status = CONFIRMED_NOT_APPLIED`，不自动重试。
- 请求超时、连接中断、进程崩溃、返回无法确认 → 进入或恢复为 `UNKNOWN` + `budget_effect_status = UNKNOWN`。
- 不得把"明确拒绝"当作 `FAILED_RETRYABLE`；进入 `BUDGET_SUBMITTING` 后本次 authorization 不得自动重试。

**Executor 调用前：**

1. 仅允许从 `BUDGET_CONSUMED` 进入。
2. 开启 SQLite 写事务。
3. Compare-And-Swap 写入 `DISPATCH_SUBMITTING` 与 `dispatch_effect_status = INTENT_RECORDED`。
4. 提交持久化。
5. 才允许发出 Executor Dispatch 请求。

**Executor 返回后：**

- 收到明确执行回执 → 保存 `DISPATCHED` 与结果，并写入 `dispatch_effect_status = CONFIRMED_APPLIED`。
- 收到完整执行结果 → `COMPLETED`。
- 收到明确、可信的拒绝且能证明**没有发生** Dispatch → `FAILED_TERMINAL` + `dispatch_effect_status = CONFIRMED_NOT_APPLIED`，不自动重试；若预算已确认扣除，必须同时保留 `budget_effect_status = CONFIRMED_APPLIED`。
- 任何不能确认是否已经执行的网络异常或进程崩溃 → 进入或恢复为 `UNKNOWN` + `dispatch_effect_status = UNKNOWN`；预算已确认扣除时保留 `budget_effect_status = CONFIRMED_APPLIED`。
- 不得把明确拒绝当作 `FAILED_RETRYABLE`；进入 `DISPATCH_SUBMITTING` 后不得自动重新派发。

#### [R4.2] 外部副作用证据的原子持久化（冻结）

**Coordinator 确认预算已扣**

```text
SQLite transaction:
  保存预算成功证据
  budget_effect_status = CONFIRMED_APPLIED
  state = BUDGET_CONSUMED
COMMIT
```

预算成功证据与状态更新必须原子提交，不能出现 `state = BUDGET_CONSUMED` 但成功证据未保存。

**Coordinator 明确拒绝且能证明未扣预算**

```text
SQLite transaction:
  保存明确拒绝证据
  budget_effect_status = CONFIRMED_NOT_APPLIED
  state = FAILED_TERMINAL
COMMIT
```

不得自动重试。

**Coordinator 结果无法确认**

```text
SQLite transaction:
  保存已有响应或诊断证据
  budget_effect_status = UNKNOWN
  state = UNKNOWN
COMMIT
```

不得重新扣费。

**Executor 确认已派发**

```text
SQLite transaction:
  保存 Dispatch 成功证据
  dispatch_effect_status = CONFIRMED_APPLIED
  state = DISPATCHED
COMMIT
```

**Executor 明确拒绝且能证明没有 Dispatch**

```text
SQLite transaction:
  保存明确拒绝证据
  dispatch_effect_status = CONFIRMED_NOT_APPLIED
  state = FAILED_TERMINAL
COMMIT
```

若此前预算已扣除，必须同时保留 `budget_effect_status = CONFIRMED_APPLIED`；不能因为最终状态是 `FAILED_TERMINAL` 就清空或重置预算扣费记录。

**Executor 结果无法确认**

```text
SQLite transaction:
  保存已有响应或诊断证据
  dispatch_effect_status = UNKNOWN
  state = UNKNOWN
COMMIT
```

若此前预算已确认扣除，必须继续保留 `budget_effect_status = CONFIRMED_APPLIED`；不得自动重新派发。

#### [R4.2.2] Budget Lookup 不得重启已经发生过的 Dispatch

Budget Lookup 只提供 Budget Effect 证据。它不能证明：

- Executor 没有收到请求；
- 工具没有执行；
- Dispatch 没有发出；
- 重新发送旧 Dispatch 是安全的。

因此，即使 `found=true` 且 `BudgetReceipt` 验签成功：

1. 只能更新 `budget_effect_status = CONFIRMED_APPLIED` 并追加证据；
2. 最终 `state` 由 `dispatch_intent_ever_recorded` 与既有 Dispatch 状态共同决定；
3. 不得因为 Budget Lookup 成功而直接进入新的 Dispatch。

禁止以下推导：

```text
found=true  =>  safe to dispatch again
```

#### 9.5.5 [R4][R4.1][R4.2][R4.2.2] 重启恢复规则

服务启动时扫描所有未完成记录：

| 崩溃前持久化状态 | 重启后处理 |
|---|---|
| `RECEIVED` | 可以继续安全的本地验证 |
| `GATE_PASSED` | 可以安全继续到预算意图阶段 |
| `BUDGET_SUBMITTING` | `UNKNOWN`，禁止重新扣费 |
| `BUDGET_CONSUMED` | 可以继续执行 Dispatch 意图阶段 |
| `DISPATCH_SUBMITTING` | `UNKNOWN`，禁止重新派发 |
| `DISPATCHED` | 若已有可信结果可恢复则完成，否则 `UNKNOWN` |
| `COMPLETED` | 返回已持久化响应 |
| `FAILED_RETRYABLE` | 仅在满足 §9.5.7 安全重试条件时重新开始 |
| `FAILED_TERMINAL` | 保持终态 |
| `UNKNOWN` | 保持终态，等待人工处置 |

- 状态意图提交与外部操作之间仍存在不可消除的不确定窗口。
- 宁可保守进入 `UNKNOWN`，也不能自动重试外部操作。
- 人工恢复**不得**简单把状态改回 `GATE_PASSED` 或 `BUDGET_CONSUMED`。
- 人工处置必须记录核对依据、操作者、时间与最终结果。

#### [R4.2] 重启时的副作用证据恢复

| 崩溃前持久化状态 | `budget_effect_status` | `dispatch_effect_status` | 恢复动作 |
|---|---|---|---|
| `BUDGET_SUBMITTING` | `INTENT_RECORDED` | `NOT_ATTEMPTED` | 无法确认 → 预算 `UNKNOWN`，`state=UNKNOWN`；禁止重扣 |
| `BUDGET_SUBMITTING` 且已有成功证据 | `CONFIRMED_APPLIED` | `NOT_ATTEMPTED` | 可恢复为 `BUDGET_CONSUMED` |
| `BUDGET_CONSUMED` | `CONFIRMED_APPLIED` | `NOT_ATTEMPTED` | 可继续 Dispatch 意图阶段 |
| `DISPATCH_SUBMITTING` | `CONFIRMED_APPLIED` | `INTENT_RECORDED` | 无法确认 → Dispatch `UNKNOWN`，`state=UNKNOWN`；禁止重派 |
| `DISPATCHED` | `CONFIRMED_APPLIED` | `CONFIRMED_APPLIED` | 若已有可信结果可完成，否则 `UNKNOWN` |
| `FAILED_TERMINAL`（Executor 拒绝） | `CONFIRMED_APPLIED` | `CONFIRMED_NOT_APPLIED` | 保持终态；不得清空预算证据 |
| `UNKNOWN` | 按已有证据保留 | `UNKNOWN` | 保持终态，等待人工处置 |

- 重启恢复只能**补充**证据，或把未知结果标记为 `UNKNOWN`；不得伪造成功或失败回执。

#### [R4.2.1][R4.2.2] Coordinator Lookup 的单调恢复表

| 当前 / 历史情况 | Budget Lookup | Budget Effect | Dispatch Effect | Authorization State |
|---|---|---|---|---|
| A. `BUDGET_SUBMITTING` 且从无 Dispatch 意图 | `found=true` + 验签通过 | `CONFIRMED_APPLIED` | `NOT_ATTEMPTED` | `BUDGET_CONSUMED` |
| B. `BUDGET_SUBMITTING` 且从无 Dispatch 意图，其余结果 | `found=false` / 异常 | `UNKNOWN` | `NOT_ATTEMPTED` | `UNKNOWN` |
| C. 已存在 `dispatch_intent_ever_recorded` | `found=true` | `CONFIRMED_APPLIED` | 保留原值（`UNKNOWN` / `INTENT_RECORDED` / `CONFIRMED_APPLIED`） | 不得为 `BUDGET_CONSUMED`；至少 `UNKNOWN` |
| D. 已确认 Dispatch（`DISPATCHED` / `COMPLETED`） | `found=true` | `CONFIRMED_APPLIED` | `CONFIRMED_APPLIED` | 保持 `DISPATCHED` / `COMPLETED` |
| E. `FAILED_TERMINAL`，预算已查清 | `found=true` + 验签通过 | `CONFIRMED_APPLIED` | `CONFIRMED_NOT_APPLIED` | 保持 `FAILED_TERMINAL` |
| F. `FAILED_TERMINAL`，Lookup 与已存事实冲突 | `found=true` 或 `found=false`，与已存事实矛盾 | 保留最强证据并追加冲突证据 | 保留原值 | 保持 `FAILED_TERMINAL`，人工复核 |
| G. `UNKNOWN`，已有 `CONFIRMED_APPLIED` | `found=false` / 异常 | 保持 `CONFIRMED_APPLIED` | 保持原值 | 保持 `UNKNOWN` |
| H. `UNKNOWN`，预算证据未知 | `found=false` / 异常 | `UNKNOWN` | 保持原值 | `UNKNOWN` |

- 只有情况 A 允许恢复 `BUDGET_CONSUMED`。
- 任何情况下都不得从 `DISPATCHED` / `COMPLETED` 回退，也不得把已确认 Dispatch 改回 `NOT_ATTEMPTED`。
- `found=false` 永远不构成否定证据，不得降级任何已确认事实。
- 恢复只允许追加证据，不允许删除或覆盖冲突证据。
- 查询结果不得把 `FAILED_TERMINAL` 或 `UNKNOWN` 恢复为可重试状态。

#### 9.5.6 [R4][R4.1][R4.2] Compare-And-Swap、SQLite 与证据持久化语义

冻结要求：

- `task_id` 唯一。
- `authorization_id` 唯一，且在安全重试时保持稳定。
- `payload_digest` 创建后不可变。
- 同一 `task_id` + 不同 `payload_digest` 必须拒绝。
- 状态转换必须比较预期旧状态（CAS），不得使用无条件 `UPDATE` 覆盖新状态。
- 多进程并发依赖 SQLite 事务与唯一约束；推荐 `BEGIN IMMEDIATE`。
- 意图状态提交必须具有明确耐久性配置：`journal_mode=WAL`、`synchronous=FULL`，并在实现文档中声明提交语义。
- 同一 SQLite 文件之外的多主机协调不在 v1 保证范围。

#### [R4.2] 副作用证据的不可覆盖规则

1. 已确认的外部副作用证据不得因后续状态迁移而删除。
2. 后续审计记录不得覆盖历史成功回执。
3. `FAILED_TERMINAL` 不代表预算和 Dispatch 均无副作用。
4. `UNKNOWN` 不得覆盖此前已经确认的副作用。
5. 重启恢复只能补充证据或把未知结果标记为 `UNKNOWN`，不得伪造成功或失败回执。
6. 人工处置必须保留原始证据、核对依据、操作者、时间与处置结果。
7. 证据记录必须与 `authorization_id` 绑定；不允许把一个授权的证据关联到另一个授权。
8. 对同一个外部操作不得通过追加一条错误记录，覆盖此前已验证的成功事实。
9. 状态更新与对应证据必须同一事务提交；证据采用追加式记录或等效的不可覆盖机制。

#### [R4.2.2] 副作用证据单调性（冻结）

1. 证据历史只追加，不删除、不覆盖。
2. 已确认的副作用状态不得被较弱证据或否定查询覆盖。
3. `lookup found=false` 不得降低任何已确认状态。
4. `UNKNOWN` 不得覆盖 `CONFIRMED_APPLIED`。
5. `FAILED_TERMINAL` 不得清空已确认的 Budget Effect。
6. `UNKNOWN` 不得把已确认的 Dispatch 降级为 `NOT_ATTEMPTED`。
7. Dispatch 一旦确认，不得回退到 `INTENT_RECORDED` 或 `NOT_ATTEMPTED`。
8. 恢复过程只能补充证据或将未知结果标记为 `UNKNOWN`。
9. 证据、状态与关联记录必须在同一事务中提交。
10. `dispatch_intent_ever_recorded` 只能从 false → true，不能反向重置。
11. 若当前判定与历史证据冲突，保留历史证据并追加冲突记录，交人工复核；不得自动改写历史。
12. 任何恢复实现不得通过删除证据来"修复"不一致状态。

#### 9.5.7 [R4][R4.1][R4.2] FAILED_RETRYABLE 与副作用证据的逻辑记录

推荐表结构：

```text
task_id                 PRIMARY KEY
authorization_id        UNIQUE
operation_id            UNIQUE, IMMUTABLE
payload_digest          IMMUTABLE
attempt_no              INTEGER
state                   ENUM
state_version           INTEGER
response_json
created_at
updated_at
```

- `operation_id` 在授权尝试创建时由 `Task.id` 初始化，之后不可变。
- `operation_id` 必须 `UNIQUE`，防止两个 authorization 共享同一 Coordinator operation。
- 同一 `task_id` 与同一 `authorization_id` 只能对应一个 `operation_id`。
- 恢复查询必须使用该持久化值，禁止重新生成或从请求体重新推导。
- 该字段为设计冻结；当前 Web `authorization_attempts` 尚未实现（`NOT_IMPLEMENTED`）。

#### [R4.2] 外部副作用证据的逻辑记录

```text
authorization_effect_evidence:
  evidence_id
  authorization_id
  effect_type          // BUDGET | DISPATCH
  effect_status
  evidence_kind        // SUCCESS_RECEIPT | LOOKUP_RECEIPT | DEFINITE_REJECTION | LOOKUP_NOT_FOUND | TIMEOUT | CONNECTION_LOST | RESTART_RECOVERY | DIAGNOSTIC
  lookup_operation_id  // 查询时使用的 operation_id；非查询证据可为 null
  evidence_payload
  evidence_digest
  observed_at
  verification_status  // VERIFIED | NOT_VERIFIED | UNVERIFIABLE
```

- `authorization_id` 关联同一授权尝试；`lookup_operation_id` 必须与 `authorization_attempts` 中持久化的 `operation_id` 相等，才允许用于恢复关联。
- `LOOKUP_RECEIPT` 只有在 `verify_budget_receipt` 通过且 `operation_id` / coordinator / budget / gateway 绑定全部匹配时，才可标记 `verification_status=VERIFIED`。
- `LOOKUP_NOT_FOUND` 只记录"查询时未找到"，不得据此设置 `CONFIRMED_NOT_APPLIED`。
- `evidence_payload` 只保存允许持久化的原始响应或审计材料，不得虚构字段。
- `evidence_digest` 用于完整性校验；`observed_at` 记录观测时间。
- `verification_status` 区分已验证、未验证或无法验证的材料。
- 该数据模型是规范建议，不代表现有仓库已经实现；具体 SQLite schema、索引与迁移留待实现阶段冻结。

安全重试要求（必须同时成立）：

1. 原状态为 `FAILED_RETRYABLE`。
2. 原尝试没有进入 `BUDGET_SUBMITTING`。
3. 原尝试没有进入 `DISPATCH_SUBMITTING`。
4. 原尝试没有发出任何 Coordinator 或 Executor 请求。
5. `payload_digest` 保持不变。
6. `authorization_id` 保持不变。
7. `attempt_no` 在事务中原子递增。
8. CAS 对旧状态与 `state_version` 进行检查。

禁止对以下状态自动重试：

```text
BUDGET_SUBMITTING
DISPATCH_SUBMITTING
BUDGET_CONSUMED
DISPATCHED
COMPLETED
FAILED_TERMINAL
UNKNOWN
```

若某个错误响应不足以证明外部操作从未发生，必须 fail closed，不得自行假设。

#### 9.5.8 payload_digest 精确编码

```text
payload_digest = sha256(
    ASCII("P2_5_1_AUTHORIZATION_PAYLOAD_DIGEST_V1") || 0x00
 || 32 bytes arguments_digest_raw        // hex 解码后的原始 32 字节
 || 32 bytes proof_bundle_digest_raw     // sha256(proof_bundle canonical bytes)
)
```

- `proof_bundle canonical bytes` 必须冻结为：UTF-8、对象键按 UTF-8 原始字节升序、无任何空白、数组保持原有顺序、整数使用十进制无前导零、禁止浮点与 null 之外的扩展类型。实现阶段必须复用 CLI 现有序列化函数并写入测试向量，不得自行实现第二套 JSON 规则。
- 不得使用字符串拼接后直接哈希而不做 hex 解码。

#### 9.5.9 [R4][R4.1][R4.2] At-most-once 结论与证据边界

```text
Web-side authorization state:
    at-most-once intent submission

Coordinator:
    no v1 cross-component deduplication guarantee

Executor:
    no v1 cross-component deduplication guarantee

Ambiguous outcome:
    UNKNOWN; no automatic retry
```

- 所有下游请求必须携带稳定 `authorization_id`；v1 **不**要求 Coordinator / Executor 去重，其行为视为 `NOT_VERIFIED`。
- v1 只保证：在同一 Web 状态机内最多一次消费/派发；跨组件崩溃窗口（W3/W4/W6）进入 `UNKNOWN`。
- 不保证外部调用完成与 Web 记录完成之间的原子性；允许存在"预算已扣但执行结果未知"。
- `UNKNOWN` 需要运维核对 Coordinator 状态与 Executor 回执；不得描述为成功，也不得描述为失败已确定。
- 任何已进入外部调用意图（`BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING`）的 authorization 一律**不自动重试**；即使收到明确拒绝，也只进入 `FAILED_TERMINAL`。
- 状态机与副作用证据分离：`state = FAILED_TERMINAL` 不代表 `budget_effect_status = NOT_ATTEMPTED`；`state = UNKNOWN` 不得覆盖已确认的 `CONFIRMED_APPLIED`。
- 预算已确认扣除后，即使 Dispatch 明确失败或结果未知，也必须保留 `budget_effect_status = CONFIRMED_APPLIED`。
- **Read-only lookup ≠ retry**：查询只能补充证据，不得重新提交预算请求，也不得放宽 At-most-once。
- 即使 Lookup 确认预算未扣，也不得自动把已进入 `BUDGET_SUBMITTING` / `UNKNOWN` / `FAILED_TERMINAL` 的 authorization 恢复为可重试。
- `found=false`、查询超时、连接失败、5xx、签名无效或绑定不匹配时必须保持 `UNKNOWN`，不得覆盖 `CONFIRMED_APPLIED`。
- Budget Lookup 只允许更新 Budget Effect，不得单独决定 Dispatch 状态，也不得把 `BUDGET_CONSUMED` 当作可重新 Dispatch 的凭证。
- 若 `dispatch_intent_ever_recorded = true`，任何恢复路径都不得回到 `BUDGET_CONSUMED`，也不得自动重新派发。
- 任何否定查询、未知结果或异常都不得降级 `CONFIRMED_APPLIED` 或已确认的 Dispatch 事实。
- **不得**声称跨组件 Exactly-once；`UNKNOWN` 不等于成功，也不等于失败已确定。
- 同步影响：O-4、O-10、PC-8、PC-18、PC-23、PC-24、PC-33、PC-34、PC-35、PC-40..PC-42 与 T3 验收要求（§12、§14、§15）。

#### 9.5.10 [R4.2][R4.2.1] Coordinator / Web / Executor 能力矩阵（固定 Parent 只读核验）

| 能力层 | 实际源码事实 | 状态 |
|---|---|---|
| Coordinator 提供 Operation Lookup | `src/online_budget/http_api.py:76,158-160`：POST `/v1/budget/lookup`，请求体 `{"operation_id": ...}`，响应 `{"found": bool, "receipt": dict|null}`；`coordinator.py:874-892` 查询 `operations LEFT JOIN receipts`；Gateway 不匹配抛 `OperationBindingConflict`，receipt 缺失抛 `CoordinatorIndeterminate` | **VERIFIED** |
| Lookup 返回可验证 BudgetReceipt | `client.py:240-253`：`BudgetReceipt.from_dict` 后调用 `verify_budget_receipt(receipt, coordinator_public_key, expected={coordinator_id, global_budget_id, gateway_id, operation_id})`；失败抛 `CoordinatorIndeterminate` | **VERIFIED（代码路径）** |
| Web Runtime 自动恢复 | `web/` 内不存在 `lookup_operation` 调用；仅 `web/spec/openapi.yaml:121` 声明端点；authorize 路径未查询，也未持久化恢复状态 | **NOT_IMPLEMENTED** |
| Web 持久化 operation_id | `web/runtime_execution.py:420-448` 将 `task.id` 作为 operation_id 写入 Execution Grant，但未保存供崩溃恢复查询的独立记录 | **NOT_VERIFIED（恢复）** |
| Executor 远程结果查询 | 无 HTTP / RPC 查询端点；OpenAPI 只有 `/v1/budget/lookup` | **NOT_IMPLEMENTED** |
| Executor 进程内 ExecutionStore 查询 | `execution_store.py:173-176 get_receipt(operation_id)`、`:178-191 load_full_record`，均为本地 SQLite 方法 | **VERIFIED（进程内）**；不构成跨进程接口 |

**正向查询（found=true）的六项验证**

只有以下条件全部成立，才允许把预算证据更新为 `budget_effect_status = CONFIRMED_APPLIED`：

1. 查询返回 BudgetReceipt。
2. 使用 `verify_budget_receipt` 验证签名通过。
3. 回执 `operation_id` 等于 `authorization_attempts.operation_id`。
4. `coordinator_id` / `global_budget_id` / `gateway_id` 与本地配置一致。
5. 保存查询响应、原始回执、验签结果、operation_id 关联结果、观测时间与 `authorization_id`。
6. 证据采用追加式写入，不得改写或删除历史证据。

验证通过后，**只**允许更新 `budget_effect_status = CONFIRMED_APPLIED`；最终 `state` 必须按以下四种情况分支，不能无条件回到 `BUDGET_CONSUMED`。

**情况 A：从未进入 Dispatch 意图**

```text
dispatch_intent_ever_recorded = false
dispatch_effect_status = NOT_ATTEMPTED
无任何 Dispatch 发送记录
```

若当前状态只是预算不确定（`BUDGET_SUBMITTING` / `UNKNOWN` 且从未进入 Dispatch），可恢复为 `BUDGET_CONSUMED`。这是继续一个**从未发生**的 Dispatch，不是重试已发生的 Dispatch。

**情况 B：已进入 Dispatch 意图**

```text
dispatch_intent_ever_recorded = true
```

必须：

- `budget_effect_status = CONFIRMED_APPLIED`；
- `dispatch_effect_status` 保持 `UNKNOWN` 或已有值；
- `state` 至少为 `UNKNOWN`；
- **不得**设置为 `BUDGET_CONSUMED`；
- **不得**自动发送 Dispatch。

**情况 C：Dispatch 已确认**

若已存在 `DISPATCHED` 或 `COMPLETED`：只允许补充 Budget Effect 证据，保持原状态，不回退、不重新派发。

**情况 D：`FAILED_TERMINAL` 且 Lookup 与已存事实冲突**

保持 `FAILED_TERMINAL`，追加冲突证据，标记人工复核；不得自动改写历史或触发新 Dispatch。

**否定查询（found=false）的四种情况**

`lookup_operation() -> found=false` **不能**推出 `budget_effect_status = CONFIRMED_NOT_APPLIED`。原因包括：请求可能在途、写入与查询存在时序窗口、外部请求可能成功但响应丢失、接口没有"该 operation_id 永不完成"的终态否定语义。

1. 若 `budget_effect_status = CONFIRMED_APPLIED`：保持该值，追加 `LOOKUP_NOT_FOUND` 证据并标记不一致，不得降级。
2. 若 `budget_effect_status = UNKNOWN`：保持 `UNKNOWN`。
3. 若 `budget_effect_status = CONFIRMED_NOT_APPLIED`：保持该值，不得升级为 `CONFIRMED_APPLIED`。
4. 若 `state = DISPATCHED` / `COMPLETED`：不得改变 Dispatch 状态。

不得自动重新发送 Coordinator 请求。

**查询异常**

查询超时、连接中断、Coordinator 5xx、响应格式不完整、回执签名无效、`operation_id` 不匹配、主体/金额等必要绑定不匹配、数据库异常，均不能推断预算已扣或未扣：保持 `UNKNOWN`，保存诊断材料，不覆盖已确认证据，不重新提交预算。

**能力边界（冻结）**

```text
Coordinator Operation Lookup:
  SOURCE_IMPLEMENTED

Web Runtime Automatic Recovery:
  NOT_IMPLEMENTED
```

- Coordinator 具备 Lookup API **不等于** Web Runtime 已接入自动恢复。
- `lookup_operation()` 是可直接调用的客户端能力；Web 只要持久化 `operation_id` 即可调用，但当前代码**未调用**。
- Read-only lookup **不等于** retry；不得据此放宽 At-most-once 限制。
- 即使查询确认预算未扣，也不得自动把已进入外部调用意图状态的 authorization 恢复为可重试状态。
- 不得虚构 Web 已调用 `lookup_operation()`，也不得把未来 T3 集成计划描述为当前已实现功能。

#### [R4.2.1] ToolExecutionDenied 的进程边界（源码核验）

| 调用位置 | 语义 | 可支持的 effect 结论 |
|---|---|---|
| `executor.py:94-106`（registry / schema / arguments） | 本地、执行前 | `LOCAL_PRE_DISPATCH_REJECTION` → `CONFIRMED_NOT_APPLIED` |
| `executor.py:205-233`（Grant / Lease / binding 校验） | 本地、执行前 | 同上 |
| `executor.py:245,269,271`（Executor Authorization / key） | 本地、执行前 | 同上 |
| `executor.py:296`（Budget Receipt 验签失败） | 本地、执行前 | Dispatch 未发生；预算已确认扣除时必须保留 `budget=CONFIRMED_APPLIED` |
| `executor.py:314,324`（schema drift / 参数不一致） | 本地、执行前 | 同上 |
| `executor.py:348-356`（capability gate） | 本地、执行前 | 同上 |
| `executor.py:421`（persisted Execution Receipt 验证失败） | **在 `store.execute_once` 之后**，工具可能已执行 | 必须 `UNKNOWN` |
| 独立 Executor 进程的 HTTP 4xx/5xx、断连、超时、普通错误字符串 | 跨进程、无法证明未派发 | `UNKNOWN` |

- 只有来自本地同一可信控制流、且在 `registry.dispatch(...)` 之前抛出的 `ToolExecutionDenied`，才可标记 `LOCAL_PRE_DISPATCH_REJECTION`。
- 不得仅凭异常名称判断安全语义；必须结合调用位置、是否已发出远程请求与进程边界。
- 普通远程错误、RPC/IPC 异常或连接失败不得自动产生 `CONFIRMED_NOT_APPLIED`。

**ExecutionReceipt `FAILED` 语义**

`execution_store.py:116-123` 在 `execute()` 抛出异常时记录 `status=FAILED`。因此 `FAILED` 表示已经进入执行路径并失败，**不能**推断 Dispatch 未发生。`verify_execution_receipt` 只校验字段集合、签名与 `status ∈ {SUCCEEDED, FAILED}`，不提供"未派发"语义。不得扩展或虚构 `ExecutionReceipt` 字段。

---

## 10. Multi-Hop 处理

每跳规则（v2 目标）：Direct Parent 签名；Runtime 逐跳验签到 Root；`child_credential_commitment` 连接下一跳 `parent_credential_commitment`；Scope 逐层求交；`cost_cap` / `expires_at` 不增；`path_depth` 逐层 +1；PI1 = Root Anchor，PI2 = 末端 credential，PI7 = Direct Parent，PI16 = 末端 Child。

### 10.1 [R3] v1 Direct Parent → Child 深度收口

电路事实（`circuit.rs:541-615,680-693`；`native.rs:17-18`）：

- root：`path_depth = 0`，`remaining_depth = max_depth`，`max_depth ∈ [1, MAX_DEPTH=4]`；
- 每一跳：`child.path_depth = parent.path_depth + 1`，`child.remaining_depth + 1 = parent.remaining_depth`，`child.max_depth = parent.max_depth`；
- `MAX_CREDENTIALS = 5`。

**v1 冻结取值**：

```text
path_depth      = 1
max_depth       = 1
remaining_depth = 0
```

含义：

- Parent（root）的 `max_depth = 1`，Child 是唯一、终端的一跳；
- Child **不允许再委托**；`remaining_depth = 0` 是硬性事实；
- Runtime 拒绝任何 `max_depth != 1` 或 `remaining_depth != 0` 的信封：`CHILD_DELEGATION_UNSUPPORTED`；
- Runtime 拒绝 `path_depth != 1`：`DELEGATION_DEPTH_UNSUPPORTED`。

#### [R4] 三个必须分开的事实

| 事实 | 内容 | 可主张的结论 |
|---|---|---|
| A. ParentDelegation Envelope | Parent 签名的授权策略限定 Direct Parent → Child（`path_depth=1 / max_depth=1 / remaining_depth=0`） | Runtime v1 只接受该策略 |
| B. Runtime Host-side enforcement | Runtime 校验 Envelope 深度字段，禁止当前 Delegation 路径继续委托 | 当前路径不能作为上游授权 |
| C. R_auth Credential Opening | 电路有自己的 Credential Chain / DelegationState 约束；其内部 Scope / State 与 Envelope 明文字段之间仍受 `P-1` 限制 | 只能主张 witness 满足电路自身约束 |

因此：

- 可以主张 Runtime v1 只接受 Direct Parent → Child。
- 可以主张 R_auth 证明其自身 witness 满足电路定义的链约束。
- **不得**把 Envelope 的 `max_depth=1` 直接称为 PI2 Opening 中的 `max_depth=1` 已被证明。
- **不得**声称 Child 在所有密码学意义下绝对不能作为其他任务的 Parent。
- **不得**声称已完成 depth 1–4 Runtime 委托链。

电路本身保留 `max_depth > 1` 的能力（`MAX_DEPTH=4`），但 v1 Runtime 不使用；这是预留给 v2 的电路能力，不是 v1 已实现的运行时能力。

#### [R4] 后续独立授权关系

Child 不得继续使用当前 Direct Parent → Child Delegation 作为上游授权创建下一跳委托。若未来要使该 Agent 成为另一条授权链的 Parent，必须使用独立的 Root Authorization Anchor、可信身份登记和新的授权链上下文，不得默认由当前 Child 权限继承。

#### [R4] P-1 保持

P-1 不因 R4 的修订而关闭。L4 仍是：

```text
Credential Opening Scope / State == ParentDelegation Envelope Scope / State
```

当前无法证明或验证该等式，继续列为 `PRE_IMPLEMENTATION_BLOCKER`；不得悄悄降低论文主张以规避该问题。

---

## 11. [R2] Runtime / Proof Gate 接入顺序

| # | 步骤 | 失败码 | CLI | Budget Δ | Dispatch Δ |
|---|---|---|---|---|---|
| 1 | Task Lookup | 404 | 0 | 0 | 0 |
| 2 | Delegation Resolution | `DELEGATION_MISSING` | 0 | 0 | 0 |
| 3 | Registry Trust + Untrusted Envelope Parse + Compound Key Lookup | `PARENT_KEY_UNKNOWN` / `PARENT_KEY_LOOKUP_AMBIGUOUS` / `REGISTRY_STALE` / `REGISTRY_ROLLBACK` | 0 | 0 | 0 |
| 4 | Parent Signature（覆盖完整 Envelope） | `PC_SIGNATURE_INVALID` | 0 | 0 | 0 |
| 5 | Key Validity（签发时 + 当前时）/ Revocation | `CREDENTIAL_NOT_YET_VALID` / `CREDENTIAL_EXPIRED` / `CREDENTIAL_REVOKED` / `REVOCATION_PRINCIPAL_MISMATCH` / `PARENT_KEY_NOT_YET_VALID` / `PARENT_KEY_EXPIRED` / `PARENT_KEY_REVOKED` | 0 | 0 | 0 |
| 6 | Parent + Child Identity Binding | `AGENT_SUBJECT_MISMATCH` / `PARENT_COMMITMENT_MISMATCH` / `CHILD_MISMATCH` / `PI7_MISMATCH` / `PI16_MISMATCH` | 0 | 0 | 0 |
| 7 | Task Scope / Cost | `SCOPE_VIOLATION` / `ROLE_REQUIRED` / `COST_EXCEEDED` | 0 | 0 | 0 |
| 8 | PI1 / PI2 / PI7 / PI16 Trusted Binding | `ROOT_ANCHOR_MISMATCH` / `PI2_MISMATCH` / `PI7_MISMATCH` / `PI16_MISMATCH` | 0 | 0 | 0 |
| 9 | Existing 4 Terminal Bindings | `EXECUTION_DENIED` | 0 | 0 | 0 |
| 10 | Official Rust CLI | outcome ≠ VALID | 1 | 0 | 0 |
| 11 | Coordinator Budget | 预算冲突 | 1 | +cost / 0 | 0 |
| 12 | Executor Dispatch | dispatch 失败 | 1 | 已扣 | 0/1 |
| 13 | Audit | — | — | — | — |

补充：

1. 步骤 2–9 全部在预算与 Dispatch 之前。
2. PI2 检查在步骤 8；**PI2 的 opening 重算**受 `P-1` 阻塞，但等值比较可先实现。
3. PI1 只与部署 Anchor 比较，绝不与信封单独比较。
4. 17 PI 与 4 terminal binding 保持不变；无需重新 Setup。
5. 步骤 6 的三件事不能互相替代：(a) `AgentRecord` 的 `agent_id ↔ zkp_subject_id ↔ agent_commitment` 映射；(b) Key 对该 Agent 的登记归属；(c) Parent Signature 对指定 Delegation 的真实授权。
6. `PI7` 与 `PI16` 必须分别等于 Registry 中对应 AgentRecord 的 `agent_commitment`；不得只因 Agent ID 字符串相同就认为绑定成立。
7. 步骤 5 必须**先**验证 Parent Key 的归属、`not_before` / `not_after` 与 `revoked_at`，**再**检查 Delegation Serial 撤销状态；不得只检查 `delegation_serial` 而遗漏 Key 级状态。
8. Key 有效期必须做**双时间检查**：`key.not_before <= delegation.issued_at < key.not_after`（签发时）与 `key.not_before <= now < key.not_after`（当前时）都必须成立；不得只检查当前时刻。
9. 上述所有 Key 与撤销检查必须发生在 CLI 调用、Budget 扣减与 Dispatch 之前；任一失败立即拒绝，Budget Δ = 0、Dispatch Δ = 0。
10. §11 步骤 3–5 与 §9.4 的 8 步规范顺序一一对应：

| 规范步骤（§9.4） | §11 位置 |
|---|---|
| 1 Registry Trust | 步骤 3 |
| 2 Untrusted Envelope Parsing | 步骤 3（仅作查询选择器） |
| 3 Compound Key Lookup | 步骤 3 |
| 4 Parent Signature | 步骤 4 |
| 5 Key Validity at Issuance | 步骤 5 |
| 6 Key Validity at Runtime | 步骤 5 |
| 7 Revocation | 步骤 5 |
| 8 Authorization Bindings | 步骤 6–9 |

11. **Parent Signature 必须先于任何 Key 时间有效性判断**；不得先以未认证的 `delegation.issued_at` 通过有效期检查，再验证签名。
12. `delegation.issued_at`、`delegation_serial`、`parent_agent_id`、`parent_key_id` 在步骤 4 成功前都只是未认证输入；其对应错误码只能在验签成功后使用。

### 11.1 [R3][R4] PI2 / T4 语义冲突的解决

必须区分四个层次：

| 层次 | 内容 | v1 状态 |
|---|---|---|
| L1 | Parent 签署 `child_terminal_credential_commitment`（PI2 值） | FIXED |
| L2 | Runtime 比较 Proof PI2 与 Parent 签署值 | FIXED（T4b 可实现） |
| L3 | Proof 证明 PI2 对应某个 Credential Opening | FIXED（电路保证，`circuit.rs:934`） |
| L4 | 该 Opening 内的 Scope / State 与 Envelope 明文字段一致 | **未解决（P-1）** |

对 L4 的明确决定：

- v1 **不宣称** Envelope Scope 与 PI2 Opening 完全一致。
- v1 的 Envelope Scope 是**独立授权策略**，只在 Host 侧用于 Task 检查；它与 Proof 内 credential 的 scope 之间没有 Runtime 可验证的等式。
- 要闭合 L4，必须在不泄露私有 opening 的前提下增加验证：选项 A 为 Rust Helper 接收 opening 并重算 Poseidon credential commitment；选项 B 为扩展 CLI 协议模式。两者都超出本阶段冻结范围，列为 `PRE_IMPLEMENTATION_BLOCKER P-1`。

状态统一（消除 R2 的自相矛盾）：

| 项 | R4 状态 |
|---|---|
| P-1 | `PRE_IMPLEMENTATION_BLOCKER`（只阻塞 L4） |
| T4b（PI2 等值比较） | **可开始**，不被 P-1 阻塞 |
| T4c（PI2 Opening ↔ Envelope 一致性） | **BLOCKED（P-1）** |
| T5 完整 E2E | 可执行 L1–L3 与 PC-1..PC-42 中未被 P-1 / P-2B / P-3 阻塞的项；L4 相关 PC-26 与主张限制 PC-36 不在可验证范围；PC-37..PC-42 为 `NOT_RUN`；完整闭环不得标记完成 |
| 报告结论 | 不得声称 "ParentDelegation/ZKP 一致性闭环已完成" |

---

## 12. [R2][R3][R4][R4.1][R4.2] PC-1..PC-42 安全攻击矩阵（全部 PROPOSED）

| 攻击 | 构造 | 拒绝层 | CLI | Budget Δ | Dispatch Δ | Audit | 错误码 | 测试级别 |
|---|---|---|---|---|---|---|---|---|
| PC-1 伪造 Parent Signature | 替换 64B 签名 | 步骤 4 | 0 | 0 | 0 | DENIED | `PC_SIGNATURE_INVALID` | 单元 + 真实 HTTP |
| PC-2 替换 Child Agent | 改 Task.assigned_agent_id 或信封 child | 步骤 6 | 0 | 0 | 0 | DENIED | `CHILD_MISMATCH` | 真实 HTTP |
| PC-3 替换 Parent Agent | 改 parent id / commitment / key_id | 步骤 3–4 | 0 | 0 | 0 | DENIED | `PARENT_KEY_UNKNOWN` / `PARENT_COMMITMENT_MISMATCH` | 真实 HTTP |
| PC-4 扩大 Tool/Resource Scope | op/target/resource/role 越界 | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_VIOLATION` | 真实 HTTP |
| PC-5 提高 Requested Cost | `> cost_cap` | 步骤 7 | 0 | 0 | 0 | DENIED | `COST_EXCEEDED` | 真实 HTTP |
| PC-6 过期 / 未生效 Delegation | `now >= expires_at` 或 `now < not_before` | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_EXPIRED` / `CREDENTIAL_NOT_YET_VALID` | 单元 + 真实 HTTP |
| PC-7 撤销后使用 | 撤销表命中 serial | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_REVOKED` | 需 Registry 夹具 |
| PC-8 重放 / 并发重复 | 同 Task 重复或并发，包含 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` 窗口 | 状态机 + `authorization_attempts` | 0/1 | 0/+1（仅首次） | 0/1（仅首次） | 重复为 `IDEMPOTENT_REPLAY` / `CONFLICT` / `UNKNOWN` | `REPLAY_CONFLICT` / `AUTHORIZATION_IN_PROGRESS` / `AUTHORIZATION_OUTCOME_UNKNOWN` | 并发 + 崩溃注入 E2E |
| PC-9 多跳替换 / 跳过中间 | depth>1 链 | 步骤 2/3 | 0 | 0 | 0 | DENIED | `DELEGATION_DEPTH_UNSUPPORTED` | v1 不可构造完整链 |
| PC-10 PI2 不一致 | Proof 的 PI2 ≠ 信封 `child_terminal_credential_commitment` | 步骤 8 | 0 | 0 | 0 | DENIED | `PI2_MISMATCH` | 真实 HTTP |
| PC-11 PI7 不一致 | PI7 ≠ Registry Parent commitment | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI7_MISMATCH` | 真实 HTTP |
| PC-12 PI16 绑定错误 | PI16 ≠ Registry AgentRecord.agent_commitment / Profile subject 映射 | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI16_MISMATCH` | 真实 HTTP |
| PC-13 `not_before` 之前访问 | `now < not_before` | 步骤 5 | 0 | 0 | 0 | DENIED | `CREDENTIAL_NOT_YET_VALID` | 单元 + 真实 HTTP |
| PC-14 Restricted Role + `Task.role=null` | scope.role 非空，Task.role=null | 步骤 7 | 0 | 0 | 0 | DENIED | `ROLE_REQUIRED` | 真实 HTTP |
| PC-15 Registry revision 回滚 | 旧 revision 文件替换 | 步骤 3 | 0 | 0 | 0 | DENIED | `REGISTRY_ROLLBACK` | 单元 |
| PC-16 Registry 长时间陈旧 | `now >= valid_until` 或 age > 300s | 步骤 3 | 0 | 0 | 0 | DENIED | `REGISTRY_STALE` | 单元 |
| PC-17 Scope / 电路枚举不一致 | 标签映射缺失或越界 | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_ENUM_MISMATCH` | 单元 + 真实 HTTP |
| PC-18 同 Task 并发重复 | 两个并发 authorize | 状态机 + CAS | 0/1 | 0/+1 | 0/1 | 首次 EXECUTED，重复 `IN_PROGRESS` / `IDEMPOTENT_REPLAY` | `AUTHORIZATION_IN_PROGRESS` / `REPLAY_CONFLICT` | 并发 E2E |
| PC-19 Root Anchor 替换 | PI1 ≠ anchor，或 anchor 被替换为旧版本 | 步骤 3/8 | 0 | 0 | 0 | DENIED | `ROOT_ANCHOR_MISMATCH` | 单元 + 真实 HTTP |
| PC-20 op/target 数值域错误 | 映射得到 `op ∉ {1,2}` 或 `target ∉ {1,2,3}` | 步骤 7 | 0 | 0 | 0 | DENIED | `SCOPE_ENUM_MISMATCH` | 单元 + 真实 HTTP |
| PC-21 Registry PoP 编码歧义 | 无长度前缀拼接导致多重字段切分 | 登记层（T2） | 0 | 0 | 0 | 拒绝登记 | `POP_ENCODING_AMBIGUOUS` | 单元 |
| PC-22 Registry 撤销记录删除 | 新 revision 删除既有撤销项 | 步骤 3 | 0 | 0 | 0 | DENIED | `REVOCATION_ROLLBACK` | 单元 |
| PC-23 Coordinator 扣费后 Web 崩溃 | W3：`BUDGET_SUBMITTING` 已落盘后崩溃，Coordinator 可能已扣费 | 重启恢复 + 状态机 | 0 | 可能 +1 | 0 | `UNKNOWN`，重试被拒 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 E2E |
| PC-24 Executor 成功后响应丢失 | W4：`DISPATCH_SUBMITTING` 已落盘，工具已执行，Web 无结果 | 重启恢复 + 状态机 | 0 | +1 | 1（已发生） | `UNKNOWN`，不自动重派 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 E2E |
| PC-25 Root Anchor 签名编码 / 替换 | 签名不符、旧 revision、同 root 冲突 commit | 步骤 3/8 | 0 | 0 | 0 | DENIED | `ROOT_ANCHOR_MISMATCH` / `ROOT_ANCHOR_ROLLBACK` / `ROOT_ANCHOR_CONFLICT` | 单元 + 真实 HTTP |
| PC-26 PI2 Opening 与 Envelope Scope 不一致 | credential 内 scope 比信封更宽 | **当前无法检测** | 0 | 0 | 0 | 不适用 | `PI2_OPENING_MISMATCH`（未来） | **BLOCKED（P-1）** |
| PC-27 `max_depth > 1` 与 v1 Direct-only 冲突 | 信封声明 `max_depth=2` | 步骤 2/5 | 0 | 0 | 0 | DENIED | `CHILD_DELEGATION_UNSUPPORTED` | 单元 + 真实 HTTP |
| PC-28 Registry Agent ID 与 ZKP Subject ID 映射不一致 | `AgentCommit(zkp_subject_id) != agent_commitment` 或同 ID 双 Subject | 步骤 3 | 0 | 0 | 0 | DENIED | `AGENT_SUBJECT_MISMATCH` | 单元 + 真实 HTTP |
| PC-29 PI16 使用 Agent ID Commitment 而非 Subject Commitment | 用 `AgentCommit(agent_id)` 生成 Proof | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI16_MISMATCH` | 真实 HTTP |
| PC-30 PI7 使用错误 Parent Subject 映射 | 指向另一 Parent AgentRecord | 步骤 6/8 | 0 | 0 | 0 | DENIED | `PI7_MISMATCH` | 真实 HTTP |
| PC-31 不同 Parent Agent 重复使用 Key ID 时错误查找 | 仅按 `key_id` 全局查找，命中错误 Agent | 步骤 3 | 0 | 0 | 0 | DENIED | `PARENT_KEY_LOOKUP_AMBIGUOUS` | 单元 + 真实 HTTP |
| PC-32 Parent Revocation 签名主体与 Delegation Parent 不匹配 | 用 Agent A 的 Key 撤销 Agent B 的 Delegation | 撤销入口 / 步骤 5 | 0 | 0 | 0 | 拒绝撤销 | `REVOCATION_PRINCIPAL_MISMATCH` | 单元 + 真实 HTTP |
| PC-33 `BUDGET_SUBMITTING` 状态崩溃后自动重复扣费 | 重启后把意图状态当作未提交 | 重启恢复 | 0 | 0 | 0 | `UNKNOWN`，禁止重扣 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 E2E |
| PC-34 `DISPATCH_SUBMITTING` 状态崩溃后自动重新派发 | 重启后重新 Dispatch | 重启恢复 | 0 | 0 | 0 | `UNKNOWN`，禁止重派 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 E2E |
| PC-35 `FAILED_RETRYABLE` 通过非原子更新产生重复尝试 | 并发重试绕过旧状态检查 | 状态机 CAS | 0 | 0 | 0 | 拒绝冲突尝试 | `AUTHORIZATION_STATE_CONFLICT` | 并发 E2E |
| PC-36 Envelope 深度字段被错误描述为 ZKP Opening 已证明 | 文档/论文声称 `max_depth=1` 已被 PI2 Opening 证明 | 文档与评审层 | — | — | — | 拒绝该安全主张 | `DEPTH_CLAIM_OVERREACH`（文档错误码） | 文档审查 |
| PC-37 Parent Key-wide Revocation | 同一 Key 签发多份 Delegation；该 Key 被 Registry Authority 撤销后，攻击者继续使用任一未过期 Delegation | 步骤 5 | 0 | 0 | 0 | DENIED；同一 Agent 其他 Key 仍可用 | `PARENT_KEY_REVOKED` | 单元 + 真实 HTTP（PROPOSED） |
| PC-38 Parent Key Expiry | Key 的 `not_after` 已过；Delegation 自身 `expires_at` 仍在未来；Child 发起授权 | 步骤 5 | 0 | 0 | 0 | DENIED | `PARENT_KEY_EXPIRED` | 单元 + 真实 HTTP（PROPOSED） |
| PC-39 Parent Key 在 Delegation 签发时尚未生效 | `key.not_before > delegation.issued_at`，但 `Runtime.now >= key.not_before` | 步骤 5（Parent Signature 之后） | 0 | 0 | 0 | DENIED；当前有效不得掩盖签发时无效 | `PARENT_KEY_NOT_YET_VALID` | 单元 + 真实 HTTP（PROPOSED） |
| PC-40 Budget 已扣但 Dispatch 被拒绝 | Scenario A：Budget 已扣后，Executor 同进程**第二次** `prepare_tool_call()` / `_verify_admission()` 本地前置校验拒绝（位于 `_dispatch_and_seal` → `execute_once` → `registry.dispatch` 之前，`executor.py:436-443`）；Scenario B：进入 `ExecutionStore.execute_once` / `registry.dispatch` 后的失败、后置 Execution Receipt 验证失败、远程拒绝或通信异常 | 状态机 + 证据持久化 | 1 | +1 | 0（A）/ 未知（B） | A：`state=FAILED_TERMINAL`、`budget=CONFIRMED_APPLIED`、`dispatch=CONFIRMED_NOT_APPLIED`；B：`state=UNKNOWN`、`budget=CONFIRMED_APPLIED`、`dispatch=UNKNOWN` | `EXECUTION_DENIED`（A）/ `AUTHORIZATION_OUTCOME_UNKNOWN`（B） | 状态机 + 故障注入（PROPOSED / NOT_RUN / NOT_VERIFIED） |
| PC-41 Dispatch 结果未知时丢失预算成功证据 | 预算证据已持久化；Dispatch 已发出；结果确认前崩溃 | 重启恢复 + 证据持久化 | 1 | +1 | 未知 | `state=UNKNOWN`；`budget=CONFIRMED_APPLIED`；`dispatch=UNKNOWN`；禁止重扣/重派 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 + 重启（PROPOSED） |
| PC-42 Coordinator 结果未知后被错误标记 | `BUDGET_SUBMITTING` 已持久化，Coordinator 结果不可确认，重启恢复 | 重启恢复 + 证据持久化 | 1 | 未知 | 0 | `state=UNKNOWN`；`budget=UNKNOWN`；`dispatch=NOT_ATTEMPTED`；禁止假定成功/失败 | `AUTHORIZATION_OUTCOME_UNKNOWN` | 故障注入 + 重启（PROPOSED） |

新增攻击的 `PRE_IMPLEMENTATION_BLOCKER` 状态：

| 编号 | 是否 BLOCKER | 说明 |
|---|---|---|
| PC-28 | 否（设计已冻结，未运行） | 需 Registry `AgentRecord` 夹具 |
| PC-29 | 否（设计已冻结，未运行） | 需真实 Proof + HTTP |
| PC-30 | 否（设计已冻结，未运行） | 需 Registry 夹具 |
| PC-31 | 否（设计已冻结，未运行） | 需多 Agent 同名 `key_id` 夹具 |
| PC-32 | 否（设计已冻结，未运行） | 需撤销入口与 Registry 夹具 |
| PC-33 | 否（设计已冻结，未运行） | 需 `authorization_attempts` + 崩溃注入 |
| PC-34 | 否（设计已冻结，未运行） | 需 `authorization_attempts` + 崩溃注入 |
| PC-35 | 否（设计已冻结，未运行） | 需并发 E2E 与 CAS |
| PC-36 | **是（P-1）** | `P-1` 关闭前不得作出"深度已被 Opening 证明"的主张 |
| PC-37 | 否（设计已冻结，未运行） | 需 Registry Key 撤销夹具，覆盖同 Agent 多 Key / 同 Key 多 Delegation |
| PC-38 | 否（设计已冻结，未运行） | 需 Key 到期夹具；Delegation 未过期但 Key 已过期 |
| PC-39 | 否（设计已冻结，未运行） | 需 Key 尚未生效、但当前已生效的夹具 |
| PC-40 | 否（设计已冻结，未运行） | 需预算成功证据 + Executor 明确拒绝回执夹具 |
| PC-41 | 否（设计已冻结，未运行） | 需预算证据 + Dispatch 崩溃注入 + 重启恢复 |
| PC-42 | 否（设计已冻结，未运行） | 需 Coordinator 超时/崩溃注入 + 重启恢复 |

诚实边界：

- PC-7 / PC-15 / PC-16 / PC-19 / PC-22 / PC-25 需要 Registry/Anchor 夹具；当前仓库没有这些状态。
- PC-28 / PC-29 / PC-30 / PC-31 / PC-32 需要 Registry `AgentRecord` / `keys[]` / 撤销入口夹具；当前仓库没有这些状态，均为 `NOT_VERIFIED`。
- PC-8 / PC-18 / PC-23 / PC-24 / PC-33 / PC-34 / PC-35 需要新增 `authorization_attempts`（含 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING`）与故障注入；在此之前为 `NOT_VERIFIED`。
- PC-9 / PC-27 在 v1 被"不支持多跳 / `max_depth != 1`"直接拒绝，不是链验证通过。
- PC-21 的 PoP 编码歧义需要实现 T2 后才能验证；编码规范已冻结但未运行。
- **PC-36 不是可执行攻击，而是安全主张限制**：只有在 `P-1` 关闭后才允许声称 Envelope 深度与 Opening 深度一致；在此之前作出该主张即视为违反本报告。
- PC-37 / PC-38 需要 Registry `keys[]` 的撤销与到期夹具；当前仓库没有这些状态，测试状态为 `NOT_RUN`，不得写成已验证。
- PC-39 需要"Key 当前已生效但签发时未生效"的夹具；PC-40..PC-42 需要 `authorization_effect_evidence` 与崩溃/重启注入，当前均为 `PROPOSED / NOT_RUN / NOT_VERIFIED`。
- PC-40 只有在源码能证明 `ToolExecutionDenied` 位于本地 `registry.dispatch` 之前时，才可采用 Scenario A；否则只能采用 Scenario B。`executor.py:421` 的 `ToolExecutionDenied` 发生在 `store.execute_once` 之后，必须归入 Scenario B。
- `ExecutionReceipt status=FAILED` 不等于未派发（`execution_store.py:116-123`）；PC-40 不得据其产生 `CONFIRMED_NOT_APPLIED`。

[**R4.2.2**] 现有 PC 的补充测试规划（不新增编号）：

| 现有 PC | 追加测试 |
|---|---|
| PC-23 / PC-33 | `BUDGET_SUBMITTING` 崩溃后 Lookup `found=true` 且 `dispatch_intent_ever_recorded=false` → 只恢复 `BUDGET_CONSUMED`；`found=false` → 保持 `UNKNOWN` |
| PC-24 / PC-34 / PC-41 | 存在 Dispatch 意图历史且 Lookup `found=true` → 不得恢复 `BUDGET_CONSUMED`，不得重新 Dispatch |
| PC-24 / PC-41 | 已 `DISPATCHED` / `COMPLETED` 时 Lookup 只能补预算证据，不得回退状态 |
| PC-42 | `found=false` / 查询异常不得把 `CONFIRMED_APPLIED` 或已确认 Dispatch 降级 |
| PC-40 | Scenario A 只能在第二次本地前置校验（`execute_once` 之前）成立；进入 `execute_once` 之后一律 Scenario B |
- **PC-26 为 `PRE_IMPLEMENTATION_BLOCKER P-1`**：v1 无法检测 credential opening 的 scope 是否宽于信封；不得报告该攻击已被拒绝。
- PC-23 / PC-24 是 At-most-once 的固有不确认窗口，**不是** Exactly-once；不得把 `UNKNOWN` 描述为成功或可自动重试。
- 全部结果均为设计预期，**未运行任何测试**。

---

## 13. 兼容性与最小实现白名单

| 项目 | 建议 | 依据 |
|---|---|---|
| R_auth 17 PI | **保持** | 新增绑定全为 Host 侧 |
| Auth Scope Chain Circuit | **保持** | Parent 真实性不在电路内 |
| Execution Grant v2 | **保持** | v1 不重定义 `parent_authorization_digest`（O-1） |
| Web `delegations` 表 | 保留展示；新增 `parent_delegation_credentials` | §6.6 |
| Agent Public Key Trust | 新增独立 Registry | §7 |
| Agent 身份映射 | 以 Registry `AgentRecord(agent_id, zkp_subject_id, agent_commitment)` 为准；Web `agents.agent_commitment` 不进入信任链 | §3.12、§7.1 |
| Registry 登记模型 | `AgentRecord` + `KeyRecord` 分离；PoP 签名消息不扩展 | §7.2 |
| 外部副作用证据 | 新增 `authorization_effect_evidence` 逻辑记录；状态与证据同事务、追加式不可覆盖 | §9.5.3–§9.5.7 |
| Runtime Profile | 新增 Registry/Anchor 配置引用；`subject_id` 只作为待校验输入，不把 Parent 身份当授权 | §5、§11 |
| RuntimeProofGate | 新增 PI1/PI2/PI7/PI16 绑定 | §11 |
| Coordinator | 不修改（v1 无 Parent 累计预算；At-most-once 不去重下游） | O-3、O-4 |
| Executor | 不修改 | 授权在 Dispatch 前 |
| Dashboard | 后续增强 | 本阶段不改 |

最小实现白名单（本阶段不创建）：

```text
必须新增：
  src/online_budget/parent_delegation.py
  src/online_budget/parent_registry.py
  src/online_budget/root_anchor.py
  tests/test_parent_delegation.py
  tests/test_parent_registry.py
  tests/test_root_anchor.py
  tests/test_web_parent_delegation_e2e.py

必须修改：
  web/server.py
  web/store.py
  web/runtime_execution.py
  src/online_budget/agent_runtime.py
  web/spec/openapi.yaml

冻结（不得修改）：
  src/online_budget/grants.py
  src/online_budget/executor_authorization.py
  src/online_budget/coordinator.py
  src/online_budget/executor.py
  experiments/p2_5_1_b3_3_1_auth_scope_chain/**
  experiments/p2_5_1_web_proof_adapter/**
  既有 WEB-1A～WEB-1D 验收文件
```

---

## 14. [R2][R3][R4][R4.1][R4.2] 风险、限制与未决问题

| 编号 | 类型 | 内容 | 状态 |
|---|---|---|---|
| O-1 | OPEN_DECISION | 是否把 `parent_delegation_digest` 写入 Grant v2 的 `parent_authorization_digest` | v1 不做 |
| O-2 | **FIXED** | Registry freshness：`valid_until` + `MAX_REGISTRY_AGE=300s` + revision 持久化，超限 fail closed | 关闭 |
| O-3 | OPEN_DECISION | Parent 级累计预算 | v1 不做 |
| O-4 | **FIXED（At-most-once）** | 7 个崩溃窗口已分析；v1 明确选择 At-most-once；进入 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` 后不自动重试，明确拒绝 → `FAILED_TERMINAL`，不确定 → `UNKNOWN` | 不称 Exactly-once |
| O-5 | OPEN_DECISION | 多跳实现时点 | v1 仅 depth=1 |
| O-6 | **FIXED（机制）** | Root Anchor 文档格式、独立 Authority、revision、有效期、替换拒绝 | 供给见 P-2B |
| O-7 | OPEN_DECISION | op/target 标签宇宙（`{1,2}` / `{1,2,3}` 已确认，标签仍未定义） | 见 P-3 |
| O-8 | OPEN_DECISION | "无角色任务"是否需要电路表示 | v1 不支持 |
| O-9 | OPEN_DECISION | state directory 整体快照回滚无法自动防御 | 依赖部署完整性/备份流程 |
| O-10 | OPEN_DECISION | 是否升级到跨组件 Exactly-once（Option A） | 需解冻 Coordinator/Executor |
| O-11 | OPEN_DECISION | 是否需要 Agent 级撤销（跨 Key） | v1 只定义 Key 撤销与 Delegation Serial 撤销；不同 Key 互不继承 |
| P-1 | **PRE_IMPLEMENTATION_BLOCKER** | PI2 opening 与 Envelope Scope 的一致性不可验证 | 仅阻塞 T4c，不阻塞 T4b |
| P-2A | **FIXED** | Root Anchor 协议格式与签名编码 | 已冻结 |
| P-2B | **PRE_IMPLEMENTATION_BLOCKER** | 首个 `root_authorization_commit` 的生成与签署仪式未执行 | 阻塞 T5 的 PC-19/PC-25 |
| P-3 | **PRE_IMPLEMENTATION_BLOCKER** | op/target 字符串 ↔ 电路 id 的正式映射表未定义 | 阻塞 T4d / PC-17 / PC-20 |
| R-1 | 风险 | Registry 被攻破等价于 Parent 身份被攻破 | 论文声明 |
| R-2 | 风险 | 二进制编码实现分歧 | 参考向量测试 |
| R-3 | 限制 | 本阶段未实现、未测试 | 全部 PROPOSED |
| R-4 | 限制 | Web `delegations.status` 无状态机 | v1 不依赖 |
| R-5 | 限制 | Web Task 与 Proof Task 仅 4 项绑定 | Host-side 限制 |
| R-6 | 风险 | state directory 与 revision/撤销表整体回滚不可自动检测 | v1 信任假设，论文声明 |
| R-7 | 限制 | v1 At-most-once，存在 `UNKNOWN` 需人工处置 | 不称 Exactly-once |
| R-8 | 风险 | `agent_id ↔ zkp_subject_id` 映射完全依赖 Registry Authority 的登记正确性 | 部署信任假设，论文声明 |
| R-9 | 限制 | Key 级撤销传播受 Registry 新鲜度限制（≤ `MAX_REGISTRY_AGE=300s`）；Parent 直接撤销只覆盖 Delegation Serial | 论文声明；Key 撤销必须走 Registry revision |
| R-10 | 风险 | Coordinator / Executor 的明确拒绝缺少签名回执，跨进程无法证明"未扣费/未派发"；预算已扣事实依赖成功回执 | 论文声明；无法证明时 `effect_status` 必须为 `UNKNOWN` |
| R-11 | 风险 | 验签前 Envelope 字段（身份、签发时间、serial）不可信；`lookup found=false` 无终态否定语义；远程拒绝与后置 `ToolExecutionDenied` 无法证明未派发 | 论文声明；只能作为查询选择器或 `UNKNOWN` |
| R-12 | 风险 | Budget Lookup 只能证明预算事实；若据此把已进入 Dispatch 意图的授权恢复为 `BUDGET_CONSUMED`，会重复 Dispatch | 论文声明；以 `dispatch_intent_ever_recorded` 与单调证据规则守卫 |

---

## 15. [R2][R3][R4][R4.1][R4.2] 下一阶段实现任务拆分

| 阶段 | 任务 | 状态 | 验收 |
|---|---|---|---|
| T1 | `parent_delegation.py`：固定顺序编码/解码/验签/digest + 身份字段（`parent_agent_id` / `parent_key_id` / 两个 Commitment）+ 参考向量 | 可开始 | 全字段、非规范输入拒绝、签名篡改拒绝、`agent_id` 被误当 Commitment 输入时拒绝 |
| T2 | `parent_registry.py`：`agents[]` / `keys[]` 编码、`AgentCommit(zkp_subject_id) == agent_commitment`、复合 Key Lookup、Domain 验签、revision 持久化、有效期、陈旧、Serial 撤销、Key 撤销与到期、Key 双时间有效性；**Parent Signature 必须先于 Key 时间校验** | 可开始 | 单元覆盖 PC-3/PC-7/PC-15/PC-16/PC-28/PC-31/PC-32/PC-37/PC-38/PC-39；未认证 Envelope 字段不得提前通过有效期检查 |
| T2b | `root_anchor.py`：Anchor 文档验签、revision、有效期、独立 Authority | 格式可开始；**首个 Anchor 值 BLOCKED（P-2B）** | 单元覆盖 PC-19/PC-25 机制部分 |
| T3 | Web：`tasks.delegation_id`、`parent_delegation_credentials`、`authorization_attempts`（10 状态 + `operation_id UNIQUE IMMUTABLE`）、`authorization_effect_evidence`（预算 / Dispatch / Lookup 证据）、`dispatch_intent_ever_recorded` 历史、重启恢复、CAS；**Coordinator Lookup 为只读补充证据** | 可开始 | 真实 HTTP；创建后不可变；`UNKNOWN` 拒绝重试；PC-8/PC-18/PC-23/PC-24/PC-33/PC-34/PC-35/PC-40/PC-41/PC-42；覆盖 Lookup 正向验签、`found=false` 不降级、查询异常、四种恢复情况、`operation_id` 关联；Web 当前**未接入** Lookup，属新增实现 |
| T4a | Runtime：Delegation 前置校验 + PI7 / PI16 身份映射验证（Registry AgentRecord）+ Parent Key 双时间与状态拒绝；**校验顺序必须与 §9.4 / §11 完全一致** | 可开始 | PC-11/PC-12/PC-29/PC-30/PC-37/PC-38/PC-39；Parent Signature 先于签发时间有效性；`PARENT_KEY_NOT_YET_VALID` / `PARENT_KEY_REVOKED` / `PARENT_KEY_EXPIRED`；109 回归不退化；正向仍 VALID |
| T4b | Runtime：PI2 等值比较 | 可开始 | PC-10 |
| T4c | Runtime：PI2 opening 重算 | **BLOCKED（P-1）** | 需先冻结 Rust Helper / CLI 模式 |
| T4d | Scope 标签映射 | **BLOCKED（P-3）** | 需先冻结 op/target 标签表 |
| T5 | 真实 E2E：PC-1..PC-42 全量规划（L1–L3 范围）；PC-40 分 Scenario A / B；Lookup 恢复必须覆盖四种情况与单调证据 | **部分 BLOCKED（P-1/P-2B/P-3）**；PC-26 / PC-36 不在可验证准入范围；PC-37..PC-42 为 `NOT_RUN`；本轮源码审计不计入测试通过 | 报告区分 VERIFIED；不得声称完整闭环 |
| T6 | 文档与 OpenAPI 同步；冻结兼容性声明 | 可开始（单独阶段） | 独立评审 |

实现准入规则（R3/R4/R4.1 冻结）：

- 未冻结规范的模块不得开始实现；`P-1` / `P-2B` / `P-3` 未解决前，T4c、T4d、T5 的对应项保持 BLOCKED。
- 可独立开始的模块（T1、T2、T3、T4a、T4b）通过测试**不代表**完整 ParentDelegation 系统可接受。
- 跨组件幂等、Root Anchor、PI2 一致性不得被其它阶段的通过结果替代。
- `agent_id ↔ zkp_subject_id ↔ agent_commitment` 映射未在 Registry 中冻结前，T4a 不得开始；T2 必须先实现 `AgentRecord` 与复合 Key Lookup。
- T3 的 At-most-once 状态机必须按 §9.5 实现全部 10 个状态（含 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING`）；禁止省略意图状态或允许意图后自动重试。
- `FAILED_RETRYABLE` 必须满足 §9.5.7 的全部条件；不得把 `BUDGET_SUBMITTING` / `DISPATCH_SUBMITTING` / `BUDGET_CONSUMED` / `DISPATCHED` / `COMPLETED` / `UNKNOWN` / `FAILED_TERMINAL` 纳入自动重试。
- Key 级撤销必须通过 Registry revision 表达；不得把 Serial 撤销消息当作 Key 撤销，也不得只校验 Serial 而遗漏 Key 的 `not_after` / `revoked_at`。
- Key 有效期必须同时校验 `delegation.issued_at` 与 `now`；只校验当前时刻视为实现错误（PC-39）。
- T3 必须实现 `authorization_effect_evidence` 与状态同事务更新；不得只记录 `state` 而丢失 `budget_effect_status` / `dispatch_effect_status`。无法取得可验证回执时，`effect_status` 必须为 `UNKNOWN`，不得臆造成功或失败证据。
- R4.1 文档通过**不代表** T1–T6 已完成；任何 Coding Agent 不得自行补全协议语义；遇到未定义字段或状态必须回到本报告。

---

## 16. 最终状态

```text
PAPER-PC-1A-R4.2.2
= READY_FOR_INDEPENDENT_REVIEW
```

本阶段未实现 ParentDelegation，未修改任何生产/测试/电路/Grant/OpenAPI 文件，未运行代码测试；测试状态 `NOT_RUN`。R4.2.2 冻结 `dispatch_intent_ever_recorded` 历史事实与副作用证据单调性，规定 Budget Lookup 只更新 Budget Effect、不得重启已发生过的 Dispatch，补齐 `authorization_attempts.operation_id` 不可变关系，并将 PC-40 Scenario A 精确到预算后的第二次本地前置校验。P-1 / P-2B / P-3 仍为 `PRE_IMPLEMENTATION_BLOCKER`。完成后停止，不自动进入 T1，也不开始 S1.4。
