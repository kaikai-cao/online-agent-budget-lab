# P6-F-0 — Paper Claim & Evidence Matrix

Stage: **P6-F-0**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent: `d81b5252ff7c4f342d585efa03d1595e28641699` (P6-D-3-R2)
Scope: documentation only. No source, protocol, fixture or experiment data was modified.

本文件的用途是把已经完成的工作压缩成一张可审查的"主张—证据"矩阵：哪些结论有源码、
测试或数据直接支持，哪些只是设计，哪些明确不主张。它是论文写作的约束，不是论文正文。

状态标签（沿用 P6-A 口径）：

| 标签 | 含义 |
| --- | --- |
| `VERIFIED` | 源码、测试或可复算数据直接支持，本轮已核对该引用存在 |
| `REPORTED` | 有报告记录，但本轮未重新执行 |
| `DESIGNED` | 只有设计、接口或预留结构，不能当作已实现能力 |
| `NOT_VERIFIED` | 无法在本仓库内确认 |
| `NOT_CLAIMED` | 论文明确不作该项声明 |

---

## A. Research Problem

### A.1 问题陈述

一个 Agent 请求访问某个受控资源时，可以用零知识证明向验证方证明"我的授权链是合法的"。
当两个 Agent 必须**共同**完成一件事时，情况发生变化：两个各自合法的授权证明，合在一起
并不构成一个合法的协作授权。

具体地，两份证明都 `VALID` 之后，仍然可能存在以下情况：

1. 两个 Child 属于不同的 Root Task（各自任务都合法，但不是同一件事）。
2. 两个 Child 的 Subtask / Assignment 被互换（各自证明内部自洽，但组合归属错位）。
3. `root_task_commit` 数值相同，但该数值没有任何可信来源说明它属于哪个真实任务。
4. 两份授权引用了同一个请求，或两个 Child 的身份相同。
5. 一方持有的合法证明被"嫁接"进另一方的 bundle。
6. 证明与签名清单所承诺的执行绑定（operation id、请求指纹）不一致。

上述每一项，单证明验证都会通过。**"各自的 Groth16 证明有效"与"跨 Agent 协作关系成立"
之间有一个明确的语义缺口**（`P6_C_1_MULTI_AGENT_MODEL.md:443` 的冻结判断：
"不能只检查两份证明都有效就认定协作关系有效"）。

### A.2 这个缺口为什么不能靠"更严格的单证明"关掉

单证明的公共输入只能约束**该证明内部**的字段关系。跨主体的相等性（同一 Parent、同一
Root Task、Child 互不相同）与外部真实性（这个 `root_task_commit` 由谁签发、是否与真实
任务记录一致）不属于任何一份证明的内部关系。因此需要三件单证明之外的东西：

- **可信的 Root Task 映射权威**：把"任务引用"解析为"任务承诺"，并能对证明的 PI[2]
  做独立核验，而不是采信签名者的字段声明。
- **签名 Manifest**：由 pinned signer 签发，声明参与者集合、各自 operation id 与请求
  指纹、协作级操作标识，使"两份证明属于同一次协作"成为可验证的事实而非约定。
- **双组证明组合验证**：在两组三证明各自通过后，执行跨组检查与绑定比对。

### A.3 问题边界（不宣称的部分）

- 不宣称解决了 Multi-Agent 系统的全部安全问题。撤销、串谋、全局预算守恒、恶意
  DB、跨机一致性均不在本工作范围内（`NOT_CLAIMED`）。
- 不宣称形式化 soundness / ZK / anonymity（`NOT_CLAIMED`）。
- 不宣称任何 multi-agent 通用的授权理论；模型是冻结的两 Child + 一 Parent + 一 Root Task
  （`P6_C_1_MULTI_AGENT_MODEL.md:111-165`）。

---

## B. System Architecture

完整技术链与各组件职责。信任边界一栏回答"该组件的输出凭什么被下游相信"。

| # | 组件 | 输入 | 职责 | 信任边界 | 验证关系 | 状态 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | O2 请求证明（AC-1 / O2 request binding） | O2 请求 body opening、request/policy/op 承诺 | 在电路内重算 `request_ref` / `request_commit` / `op_digest`，字段替换即约束失败 | 证明本身只保证内部一致；请求内容真实性由 Host 侧构造与承诺保证 | 其 `PI[1/2/3]` 必须与 R_auth 的 `PI[7/8/9]` 相等 | `VERIFIED`（`P6_A_SCOPE_AND_EVIDENCE_MAP.md:151`，B_3_3_3，93 tests） |
| 2 | `R_auth` 委托证明 | Root Anchor、Credential Chain、四维 Scope、DelegationState | 约束委托非扩张：scope 子集、depth/remaining/expiry/policy/cost cap | 不验证 Parent 签名（由 Host 边界外部验签）；不证明 registry 真实性 | `PI[6]` Parent、`PI[15]` Child、`PI[2]` Root Task、`PI[3]/[4]` Subtask/Assignment、`PI[12]` 资源边根 | `VERIFIED`（B_3_3_1，84,445 约束，30 tests 含 25 个 R1CS 负例） |
| 3 | B.3.1.8 allocation-state 证明（B318） | allocation state、request_commit、edge binding、expected O2 request | 绑定资源分配状态到同一请求与资源边 | 不证明实际扣减发生过；ledger 层未闭合 | `PI[0/1/2]` 必须与 R_auth 的 `PI[10/7/11]` 相等 | `VERIFIED`（B_3_3_5_1/B_3_1_8；`P2_5_1_B_3_1_8_O2_REQUEST_BOUND_MEMBERSHIP.md`） |
| 4 | Trusted `ResourceEdgeRoot` anchor | pinned publisher registry、RootRecord 签名、binding consistency、freshness | 作为唯一资源信任根：`R_auth.PI[12]` 必须等于受信任根承诺 | 证明对外部锚点的核验，**不是**证明间等式 | 7 项检查中的第 7 项 | `VERIFIED`（P6-B-1，`NO_CHANGE_REQUIRED`） |
| 5 | Root Task Mapping Authority | `RootTaskDescription`、issuer 签名密钥、SQLite 持久化 | `issue()` 建立映射，`lookup()` 解析引用，`verify_proof_pi2()` 独立核验证明 PI[2] | 只有被 pinned 的 issuer key 的签名被接受；权威是**唯一**把"引用"变成"承诺"的地方 | 组合器对两个 Child 各调用一次，两次都必须通过 | `VERIFIED`（`src/online_budget/root_task_mapping_authority.py`；映射冲突拒绝见 A-06） |
| 6 | Signed Collaboration Manifest | pinned signer 私钥、两个 Child 的真实请求 | 声明参与者集合、parent identity、root task commit、协作 operation id、每个 Child 的 operation id 与请求指纹 | 可信来源由 pinned signer 决定；签名只保证"谁签发"，不保证"内容为真" —— 内容真实性由第 5 项独立核验 | 被组合器验签、校验 schema 与有效性窗口、校验 signer 是否 pinned | `VERIFIED`（`src/online_budget/collaboration_composition.py`；M-01…M-13 全拒绝） |
| 7 | Per-child ThreeProofVerifier | 一组三证明 + 三把独立 prepared VK + 受信任资源根 | 三次独立 `Groth16::verify`，再 6 项跨证明公共输入相等检查，加 1 项外部锚点比较 | 不聚合、不递归；"组合验证"不是"单个聚合证明" | 输出 `VALID` / `PROOF_INVALID` / `WIRE_ERROR` / `UNKNOWN_VK_SET` | `VERIFIED`（`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs`；`P6_A_SCOPE_AND_EVIDENCE_MAP.md:127,159`） |
| 8 | Dual-group composition verifier | Manifest + 签名 + 两 Child bundle + 两个 runner + Authority | 见下方执行顺序；输出 `ACCEPT` / `REJECT` 二值语义 | 依赖 5 与 6 的可信性；任一未知视为拒绝 | 每个 Child 各自三证明通过 → 跨组检查 → Authority 双次重验 → 绑定比对 | `VERIFIED`（`collaboration_composition.py`；P6-C-2-3 的 47 行矩阵即由它产生） |
| 9 | Dispatch fail-closed 门（`require_dispatch_eligible()`） | 组合结果 | 拒绝一切 dispatch | 未集成 C8 委托真实性，因此**拒绝是保守策略，不是已验证的授权判断** | 与组合结果分离的证据维度 | `FAIL_CLOSED`（`VERIFIED` 为"拒绝行为"，`NOT_CLAIMED` 为"授权正确性"） |

### B.1 观察到的层叠顺序

`P6_C_2_3_MA09_ATTACK_VALIDATION.md:239-249` 记录了实际执行顺序，这也是论文中描述
"成本分层"的依据：

```
manifest envelope / signature / validity
  -> pinned signer
  -> per-child three-proof verification (real CLI)
  -> ExecutionBinding (operation id, fingerprint)
  -> cross-group equalities and per-child bindings
  -> Root Task Authority (per child)
  -> dispatch gate
```

两个直接推论（`VERIFIED`）：

- 信封级攻击成本为 **0 次证明验证**；携带证明的攻击成本为 1–2 次 CLI 调用。
- 只有 `A-01`（未知引用）与 `A-04`（已撤销映射）真正到达 Authority —— 因为到达它
  需要两组证明都有效。

### B.2 两级结果语义（论文中不可混用）

| 层级 | 组件 | 成功值 | 失败值 |
| --- | --- | --- | --- |
| 单 Child 证明验证 | `ProofCliRunner.verify()` / ThreeProofVerifier | `VALID` | `PROOF_INVALID` / `WIRE_ERROR` / `UNKNOWN_VK_SET` |
| 双 Group 组合验证 | `CollaborationCompositionVerifier.verify()` | `ACCEPT` | `REJECT` |

这两个值不能互换。把 `ACCEPT` 写成 `VALID` 会让真实的组合成功被误判为异常（这正是
P6-D-1-R2 修正的问题），论文的图表与正文必须保持这一区分。

---

## C. Research Contributions

四个候选贡献，按"系统 / 验证机制 / 实验评估"分类。每个都给出**不能声称**的内容，
因为审稿人最先质疑的正是边界扩张。

### C.1（验证机制）跨主体协作授权的组合验证层

- **技术问题**：两份各自有效的授权证明，不能推出协作关系成立（§A.1）。
- **实现的机制**：`CollaborationCompositionVerifier.verify()` 在两组三证明各自通过后，
  依次执行：Manifest 验签与有效性窗口 → pinned signer 查找 → participant set 完整性 →
  每 Child 三证明（真实 CLI）→ ExecutionBinding（operation id、请求指纹与 Manifest
  逐项比对）→ 跨组相等/不等（Parent 相同、Root Task 相同、Child 不同、Subtask 不同、
  Assignment 不同）→ Authority 双次重验 → 二值 `ACCEPT`/`REJECT`。
- **代码证据**：`src/online_budget/collaboration_composition.py`；`web/proof_cli.py`
  （`ProofCliRunner` 每次调用一个 `subprocess.Popen`）；`src/online_budget/root_task_mapping_authority.py`。
- **测试/实验证据**：P6-C-2-2 正例（`CTRL-01`）与跨组负例；P6-C-2-3 的 47 行攻击矩阵
  中 39 行 `REJECT`；P6-D-3 的 D-06 在真实组件下产生 `ACCEPT`（100 个计入样本，全部成功）。
- **可支持的论文结论**：在冻结模型内，把"独立证明有效"提升为"带跨主体关系约束的协作
  授权判定"是可实现且可被测的；该判定能拒绝身份、任务、绑定与证明嫁接类攻击。
- **不能声称**：不是单个聚合证明；不是递归 SNARK；不覆盖三个以上 Child；不构成
  soundness 证明；不覆盖 C8 委托真实性（见 §F）。

### C.2（系统）以映射权威为唯一可信来源的 Root Task 绑定

- **技术问题**：`root_task_commit` 数值相等是必要条件，不是可信来源。签名者可以声明
  任意映射，签名本身无法证明该声明为真。
- **实现的机制**：`RootTaskMappingAuthority` 持久化"引用 → 描述 → 承诺"，`issue()` 拒绝
  同引用异描述的重复签发（`ROOT_TASK_MAPPING_CONFLICT`），组合器对两个 Child 都调用
  `verify_proof_pi2()`，把证明的 PI[2] 与权威持久化状态独立比对。
- **代码证据**：`root_task_mapping_authority.py`（`issue` / `lookup` / `verify_proof_pi2`）；
  `collaboration_composition.py` 的两次 Authority 调用。
- **测试/实验证据**：`A-01`（未知引用）、`A-04`（已撤销）在两组证明均 `VALID` 之后被
  `ROOT_TASK_AUTHORITY_REJECTED` 拒绝；`A-06` 的重复签发被权威拒绝且原映射仍可验证；
  P6-D-3 的 D-04 单独测量该路径（P50 500.100 µs）。
- **可支持的论文结论**：把"任务归属"从签名字段比较，改为对权威持久化状态的独立核验，
  可以在不修改证明电路的前提下关闭"数值相同但无来源"的缺口。
- **不能声称**：不防整库回滚（权威只保证每引用的持久化 head 一致，不是外部锚定）；
  不是分布式共识；不宣称密钥管理或 HSM 级保护。

### C.3（系统）组合判定与派发授权的证据分离

- **技术问题**：把"协作关系成立"和"允许派发"当成同一个布尔值，会让未集成的能力
  （C8 委托真实性）被静默地当作已验证。
- **实现的机制**：组合层输出 `ACCEPT`/`REJECT`；派发层由 `require_dispatch_eligible()`
  无条件拒绝；攻击矩阵把派发记录为三态 `REFUSED` / `PERMITTED` / `NOT_APPLICABLE`，
  并对"没有产生组合结果"的实验强制写 `NOT_APPLICABLE`（A-06 即此类）。
- **代码证据**：`collaboration_composition.py` 的 dispatch gate；P6-C-2-3 的
  `AttackRecord`（已删除 `dispatch_eligible` 布尔字段）。
- **测试/实验证据**：47 行中 46 行 `REFUSED`、1 行 `NOT_APPLICABLE`、0 行 `PERMITTED`；
  对称的矩阵完整性检查逐行校验 `proof_calls == len(cli_outcomes)` 等不变量。
- **可支持的论文结论**：当某个安全层尚未集成时，把它表达为"fail-closed 且证据缺席"，
  比把它表达为一个可被外部开关改变的能力更可审查。
- **不能声称**：fail-closed 不是"已验证的派发授权"；它拒绝合法协作同样是预期行为，
  论文不得把 46 次拒绝写成 46 个被防御的攻击。

### C.4（实验评估）可复算的协作授权成本测量方法

- **技术问题**：多组件验证链的耗时容易被"把嵌套观测相加"或"用配对失败的数据算置信
  区间"污染。
- **实现的机制**：冻结协议（P6-D-0-R3）定义实验矩阵、冷热规则、配对 scope 与派生量规则；
  `harness.py` 把测量接到真实组件并用计数器核对 CLI 调用与证明数量；`summarize.py` 做
  nearest-rank、10 000 次确定性 bootstrap、配对失败整 scope 回退独立 bootstrap；
  `run_formal.py` 负责调度、逐条持久化、环境记录与报告渲染。
- **代码证据**：`research/p6/benchmarks/{harness,fixture,provision,stats,summarize,run_formal}.py`；
  协议 `research/p6/P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md`。
- **实验证据**：D-01…D-07 各 100 个计入样本，848 条迭代全部成功；两个配对 scope 各
  100 对；原始 JSONL 与 SHA-256 见 §E.5。
- **可支持的论文结论**：可以为"组合验证相对单组验证的倍率"和"非证明组件的固定成本"
  提供带置信区间的定量描述，且数据可从原始记录复算。
- **不能声称**：不是端到端 Runtime 延迟；不是并发吞吐；不是跨机器结论；不拆分纯证明
  时间与进程启动时间；不比较 Halo2。

---

## D. Security Evaluation

### D.1 威胁模型与边界

`P6_C_1_MULTI_AGENT_MODEL.md:449`：攻击者可控制自己持有的 wire、proof、公开输入呈现
与数据库写权限，**但不在信任根内** —— 不能伪造 pinned signer key、registry key 或
受信任 RootRecord 签名。

模型边界（冻结）：一 Parent、一 Root Task、两 Child、每组三证明、单跳 `ParentDelegation`
（不做递归委托）、第一版不做层级预算与串谋可证安全。

### D.2 攻击分类与结果

矩阵共 **47 行**，由 `tests/security/test_p6_c_2_3_ma09_attacks.py` 在运行时写出，
表格是产物而不是抄写（`P6_C_2_3_MA09_ATTACK_VALIDATION.md:155-157`）。

| 维度 | 行数 | 结果 |
| --- | --- | --- |
| composition（组合验证） | 40 | 39 `REJECT`，1 `ACCEPT`（`CTRL-01` 完整协作正例） |
| snapshot（快照不可变性） | 1 | 1 `ACCEPT`（`E-05`：调用中修改映射不能改变已验证字节，`ACCEPT` 是该对照的正确结果） |
| dispatch（派发门） | 5 | 5 `ACCEPT`（`CTRL-02` 正例，`C-01`…`C-04` 为"组合接受后被派发门拒绝"） |
| authority_api（权威 API） | 1 | `NOT_APPLICABLE`（未产生组合结果） |

按结果值统计：组合结果 **7 个 `ACCEPT`**（`CTRL-01`、`CTRL-02`、`E-05`、`C-01`…`C-04`）、
**39 个 `REJECT`**、**1 个 `NOT_APPLICABLE`**；派发状态 **46 个 `REFUSED`**、**1 个
`NOT_APPLICABLE`**、**0 个 `PERMITTED`**。维度归属与结果值是两套统计：`E-05` 属于
`snapshot` 维度，其 `ACCEPT` 是对照组的预期结果，不计入 composition 维度。

按层统计被拒的 39 行：

| 拒绝层 | 行数 | 代表用例 | 状态 |
| --- | --- | --- | --- |
| manifest 信封（13 例，均 0 次证明验证） | 13 | `M-01`…`M-08`、`M-10`、`M-11`、`M-13`、`E-06`、`E-07` | `VERIFIED_PROTECTED` |
| signer-pin | 1 | `M-12` | `VERIFIED_PROTECTED` |
| 三证明（真实 CLI） | 18 | `P-01`…`P-14`、`A-03`、`A-05`、`A-07`、`E-04` | `VERIFIED_PROTECTED` |
| ExecutionBinding | 3 | `E-01`…`E-03` | `VERIFIED_PROTECTED`（两份证明仍 `VALID`） |
| cross-group | 2 | `M-09`（参与者对调）、`A-02`（root task 被替换） | `VERIFIED_PROTECTED` |
| root-task-authority | 2 | `A-01`、`A-04` | `VERIFIED_PROTECTED`（各 2 次证明验证后拒绝） |

### D.3 四个维度不可混淆

- **Composition**：协作关系是否成立。`ACCEPT` 表示"在本模型内关系一致"，不表示"派发
  允许"。
- **Snapshot**：调用进行中篡改请求映射，不能改变已被验证的字节。这一维度只有对照用例
  `E-05`，其 `ACCEPT` 是正确结果，不能与组合维度的 `ACCEPT` 混为一谈。
- **Authority API**：权威自身的写入语义（重复签发被拒绝、原映射仍有效）。它不产生组合
  结果，因此派发维度记 `NOT_APPLICABLE`。
- **Dispatch**：`require_dispatch_eligible()` 是否在真实结果上被调用并拒绝。三态字段
  取代布尔值，正是为了不让"从未尝试"伪装成"已拒绝"。

`NOT_APPLICABLE` 的唯一合法用法是"该实验没有产生组合结果，因此派发既未尝试也未观测"。
把它用于"拒绝了所以没问题"会制造没有发生过的证据。

### D.4 证据强度：46 次 REFUSED 不等于 46 个已防御的攻击

必须分开表述的三件事（`P6_C_2_3_MA09_ATTACK_VALIDATION.md:228-237`）：

1. **`authorization_reference_binding_checked`** —— Manifest、证明与外部提供的委托字段
   彼此一致。普通数据即可满足，`C-01` 用伪造的匹配上下文即可让它为真。
2. **委托真实性（C8）** —— registry 验签、有效性窗口、撤销。**未集成**，47 行中没有任何
   一行测试它。
3. **派发授权** —— `FAIL_CLOSED`，拒绝一切，包括完全合法的协作（`CTRL-01`）。

因此：

- `C-01`…`C-04` 的 `ACCEPT` 是"组合层按设计接受"，同时被派发门拒绝——这**不是**
  一个已验证的安全属性，而是一个未完成能力的保守表现。
- 46 个 `REFUSED` 分布在 39 个 `REJECT`、7 个 `ACCEPT` 上；其中 7 次的组合结果是
  `ACCEPT`。把它们统一描述成"阻止了 46 次攻击"是错误的。
- 真实 Groth16 与 Host 层验证的边界：`P-01`…`P-14` 由生产 Rust CLI 与真实证明验证；
  Manifest、绑定、跨组相等性由 Host 层 Python 验证。两者证据类型不同，不能互相替代。

---

## E. Performance Evaluation

### E.1 协议与实现链

| 层 | 产物 | 状态 |
| --- | --- | --- |
| 测量协议 | `P6_D_0_MULTI_AGENT_PERFORMANCE_PROTOCOL.md`（R3 冻结）：矩阵、冷热、36 次迭代→30 计入、配对 scope、派生量规则 | `VERIFIED`（文档冻结） |
| Harness | `harness.py`：真实 probe、`measure()` 校验 CLI 调用/证明数量/预期结果、`run_block` | `VERIFIED` |
| Fixture / Provisioning | `fixture.py`、`provision.py`：fixture digest、真实 Authority 签发、pinned signer、签名 Manifest、两组独立 config/state | `VERIFIED`（P6-D-2、R1） |
| 正式执行 | `run_formal.py`：两个配对 block + 四个独立 series、逐条持久化、中断处理、环境记录、报告渲染 | `VERIFIED`（P6-D-3、R1、R2） |
| 统计 | `summarize.py` / `stats.py`：nearest-rank、10 000 次 bootstrap、配对回退、离群敏感性 | `VERIFIED`（P6-D-1 系列） |

### E.2 实验定义（冻结矩阵，不得改写）

| 编号 | 测量内容 | 预期结果 | 每组迭代 |
| --- | --- | --- | --- |
| D-01 | 单 Child 三证明 Groth16 验证 | `VALID` | 106（1 + 5 + 100） |
| D-02 | 两个 Child 六证明验证 | `VALID` | 106 |
| D-03 | Manifest 生产验证路径（parse + canonical bytes + pinned signer + 验签 + 有效期窗口） | `OK` | 106 |
| D-04 | Authority `verify_proof_pi2`，含内部 `lookup` 嵌套观测 | `OK` | 106 |
| D-05 | 两 Child ExecutionBinding 与 Manifest 逐项比对 | `OK` | 106 |
| D-06 | 双组完整组合验证 | `ACCEPT` | 106 |
| D-07 | Rust `WIRE_ERROR` 诊断 | `WIRE_ERROR` | 106 |

D-07 是诊断性实验，不参与组件成本求和。

### E.3 正式实验环境（`REPORTED`，单机）

| 项 | 值 |
| --- | --- |
| Run ID | `p6d3-20261212-a` |
| CPU / 逻辑核 | Intel64 Family 6 Model 183 / 28 |
| 内存 | 31.69 GiB |
| OS | Windows 11 `10.0.26320` |
| Python / Rust / SQLite | 3.14.7 / rustc 1.98.1 / 3.50.4 |
| 电源模式 | 平衡；后台负载：无刻意负载 |
| Harness commit | `0dcfe96fcb36f1c82dd0a65d52263214bf6a6978` |
| Fixture digest | `9cde1690dbb2ddffadc24f4bf956f00f2a6529144a760a62aae9bb3befd4272b` |
| CLI binary SHA-256 | `b92f86e32656652c9dd0e8492efa33f764bbb619968a9b138296cde029789e59` |

### E.4 统计口径

- 只计入 counted attempts（每实验 100）；`first_call` 与 5 次 warm-up 全部排除。
- 成功率的分母包含失败的计入尝试；本轮全部成功（1.0000）。
- 配对：`D01_D02` 与 `D06_D01` 各 100 对，分别使用各自 block 内的 D-01 基线，
  两基线**不复用**（P50 分别为 27.213 ms 与 27.896 ms）。
- 置信区间：配对 bootstrap，10 000 次重采样，`seed=0`，确定性。
- `t_authority_lookup` 是 `t_authority` 的嵌套观测值（§4.1），**不得**加入组件求和。
- 组件成本：`T_measured_component_sum = P50(D-03) + 2 × P50(D-04) + P50(D-05)`。

### E.5 正式结果（`REPORTED`）

| 实验 | n | P50 | P95 | Mean ± SD | 成功率 |
| --- | --- | --- | --- | --- | --- |
| D-01 | 200（两基线合并） | 27 610.700 µs | 32 376.100 µs | 28 183.455 ± 2 520.883 µs | 1.0000 |
| D-02 | 100 | 55 088.900 µs | 60 519.400 µs | 55 921.082 ± 3 648.019 µs | 1.0000 |
| D-03 | 100 | 89.000 µs | 111.500 µs | 94.071 ± 10.690 µs | 1.0000 |
| D-04 | 100 | 500.100 µs | 771.200 µs | 543.026 ± 97.678 µs | 1.0000 |
| D-05 | 100 | 28.600 µs | 31.800 µs | 29.059 ± 1.429 µs | 1.0000 |
| D-06 | 100 | 58 060.700 µs | 66 250.600 µs | 58 838.763 ± 3 770.060 µs | 1.0000 |
| D-07 | 100 | 16 187.600 µs | 18 022.600 µs | 16 398.223 ± 872.796 µs | 1.0000 |

配对分析：

| Scope | 比值 | 95% CI | 差值 | 95% CI | 配对数 |
| --- | --- | --- | --- | --- | --- |
| `D01_D02`（D-02/D-01） | 2.0233 | [1.9966, 2.0450] | 27 876 µs | [27 239, 28 453] | 100 |
| `D06_D01`（D-06/D-01） | 2.0818 | [2.0576, 2.1009] | 30 180 µs | [29 639, 30 667] | 100 |

组件成本：`89.000 + 2 × 500.100 + 28.600 = 1 117.800 µs`。

离群敏感性（仅标记，不剔除）：D-01 15、D-04 17、D-05 15、D-02 3、D-06 6、D-03 2、
D-07 0；排除后 P50 变化均在 1.5% 以内。

原始数据（不在仓库内，位于 `D:\Research\p6-d-3-results`）：

| 文件 | SHA-256 |
| --- | --- |
| `raw/D01_D02.jsonl` | `2aa84785919a00d5dd744870575e65e7af26fc8c6381935e5083363174df0dcb` |
| `raw/D06_D01.jsonl` | `544714b25da039a6d1a2aa27c739f57d57cff1c61cc881cb4ab9a0e3052221ae` |
| `raw/D03_D04_D05_D07.jsonl` | `12cfa59a8564a6b12f36e62a70f33f51fe9a9a1d6782d27d3cf6340bf0016712` |
| `summaries/benchmark_summary.json` | `a628b9d4a2cae9d1ed554eb7238676aeaae28081d90b165fc83518daf649a47a` |

### E.6 五种数字不能互相替代

| 类型 | 例 | 能说明什么 | 不能说明什么 |
| --- | --- | --- | --- |
| 正式测量 | 上表 100 个计入样本 | 该环境下该组件的可测耗时分布 | 跨机器/跨负载普遍性 |
| 单次 smoke | 七项各一次 | 接线是否成立、结果值是否符合矩阵 | 任何分布或统计结论 |
| 测试结果 | `103 passed, 2 skipped` | 代码行为符合断言 | 性能或安全性证明 |
| 机制级测量 | D-03/D-04/D-05 | 指定组件的成本 | 端到端调用成本 |
| 端到端延迟 | 未测量 | —— | 本阶段 `NOT_CLAIMED` |

D-06 的 58.061 ms 与组件合计 1.118 ms 之间的差额，包含两次 CLI 子进程往返、两次 Authority
调用之外的开销等；论文不得把这个差额解释成"纯组合逻辑成本"或"纯进程启动开销"。

---

## F. Limitations

以下均为当前系统**尚未实现或尚未验证**的部分。任何一条都不得在论文中写成已实现能力。

| # | 限制 | 状态 | 依据 |
| --- | --- | --- | --- |
| 1 | C8 委托真实性（registry 验签、窗口、撤销）未接入 Dispatch | `NOT_INTEGRATED` | `P6_C_2_3_MA09_ATTACK_VALIDATION.md:219-237` |
| 2 | `require_dispatch_eligible()` 对 `ACCEPT` 结果仍 fail-closed | `FAIL_CLOSED` | 同上，46 行 `REFUSED`、0 行 `PERMITTED` |
| 3 | 双组组合验证未接入完整 Runtime E2E | `NOT_INTEGRATED` | `RuntimeProofGate` 未与组合器接线；P6-A §B.2 层次⑤ |
| 4 | Manifest nonce 一次性消费未闭环 | `NOT_TESTED` | `P6_C_2_3_MA09_ATTACK_VALIDATION.md:282` |
| 5 | 跨数据库原子性与回滚边界未解决 | `NOT_TESTED` | 同上 `:274-276`；C13 为 `DESIGNED` |
| 6 | 未证明外部执行效果具备原子性 | `NOT_CLAIMED` | `P6_C_1_MULTI_AGENT_MODEL.md:441` |
| 7 | 评估范围冻结为两 Child + 一 Parent + 一 Root Task | `DESIGNED`（超此范围） | `P6_C_1_MULTI_AGENT_MODEL.md:111-165` |
| 8 | 未完成 Halo2 对比 | `NOT_CLAIMED` | P6-E 未启动 |

附加的诚实边界：

- `collaboration_operation_id` 被签名但未绑定到任何子请求字段。
- 权威只能检测引用级替换，不能检测整库回滚。
- 真实 E2E 的历史运行结果属于 `REPORTED`，本轮未复现。
- 两 Child 需要两套 pinned `(config, state)`，其部署编排未实现。

---

## G. Research Questions

三个问题都能被现有证据回答；每个都标出证据与证伪边界。

### RQ1 — 如何把多个 Agent 的独立授权证明组合为具有可信跨主体关系约束的协作授权验证？

- **证据**：§B 的组件链；`collaboration_composition.py` 的执行顺序；`CTRL-01` 的
  `ACCEPT`；`M-09`（参与者对调）、`A-02`（root task 替换）、`E-01`…`E-03`（绑定）
  的 `REJECT`；D-06 在真实组件下的 `ACCEPT`。
- **能回答到什么程度**：给出一个具体的、可运行的组合判定过程，并证明它能拒绝若干
  类"各自证明有效但关系不成立"的输入。
- **证伪边界**：不能回答"这类判定在一般情况下是完备的"；模型冻结在两个 Child。

### RQ2 — 所提出的可信 Host/Manifest/Proof 组合机制能否有效拒绝指定的跨主体授权攻击？

- **证据**：47 行矩阵中 39 行 `REJECT` 及其拒绝层分布（§D.2）；`P-11`/`P-12` 证明
  跨 Agent 嫁接被拒；`P-05` 证明跨 config 使用被拒；`E-01` 证明只有绑定层出错时
  两份证明仍 `VALID`。
- **能回答到什么程度**：对**指定**攻击集合，能给出拒绝位置与证据维度。
- **证伪边界**：不是"46 次攻击被防住"；C8 真实性、nonce 重放、跨库回滚未被测试。

### RQ3 — 多 Agent 协作授权组合机制带来多少验证与授权开销，主要成本来自哪些组件？

- **证据**：§E.5 的 P50/P95/CI；D-02/D-01 = 2.0233、D-06/D-01 = 2.0818；
  D-03/D-04/D-05 的组件成本合计 1 117.800 µs。
- **能回答到什么程度**：在该环境下，组合验证约为单组验证的 2.02–2.08 倍，
  非证明组件合计约 1.1 ms 量级。
- **证伪边界**：不含端到端 Runtime 延迟、并发、跨机器；不拆分纯证明与纯启动成本；
  不比较 Halo2。

---

## H. Paper Structure

| 节 | 主要论点 | 所需证据 | 状态 |
| --- | --- | --- | --- |
| 1. Introduction | 多 Agent 协作中"各自证明有效"不等于"关系成立" | §A.1 的六类失效场景；一张反例图 | `DESIGNED`（写作） |
| 2. Background and Related Work | Groth16、委托链、ZKP 授权、多 Agent 授权的既有工作 | `related_work_matrix.md`、`RELATED_MECHANISM_COMPARISON.md`；需补最新文献 | `REPORTED`（需补外部文献） |
| 3. System Model and Threat Model | 参与者、信任根、攻击者能力、冻结范围 | `P6_C_1_MULTI_AGENT_MODEL.md` §2、§8；§D.1 | `VERIFIED` |
| 4. Multi-Agent Authorization Architecture | 八组件职责与信任边界 | §B 表格；`P6_A_SCOPE_AND_EVIDENCE_MAP.md` §B.2/B.3 | `VERIFIED` |
| 5. Cross-Agent Proof Composition | 组合判定顺序、两级结果语义、绑定与权威核验 | `collaboration_composition.py`；§B.1、§B.2 | `VERIFIED` |
| 6. Security Evaluation | 47 行矩阵、拒绝层分布、fail-closed 的诚实表述 | §D；`P6_C_2_3_MA09_ATTACK_VALIDATION.md` | `VERIFIED`（实验）/ `REPORTED`（执行） |
| 7. Performance Evaluation | 协议、配对、倍率、组件成本 | §E；`P6_D_3_FORMAL_PERFORMANCE_REPORT.md` | `REPORTED` |
| 8. Limitations and Discussion | 八项限制与"不主张"清单 | §F | `VERIFIED`（作为限制陈述） |
| 9. Conclusion | 回到 RQ1–RQ3，逐条限定 | §G | `DESIGNED`（写作） |

写作约束（供后续阶段遵守）：

1. 每个数字必须能在原始 JSONL 或 summary 中找到；不得手工改写。
2. 每个安全结论必须注明拒绝层与证据维度（composition / authority_api / dispatch）。
3. 不得把 `FAIL_CLOSED` 描述成 `VERIFIED_PROTECTED`。
4. 不得把组件成本相加结果当成端到端延迟。
5. 不得编造相关工作或引用未读过的文献。

---

## 交付

| 项 | 值 |
| --- | --- |
| Parent | `d81b5252ff7c4f342d585efa03d1595e28641699` |
| 新增文件 | `research/p6/P6_F_0_PAPER_CLAIM_AND_EVIDENCE_MATRIX.md` |
| 修改文件 | 无 |
| 提交前检查 | `git diff --check`；白名单核对 |

**状态：P6_F_0 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不启动 P6-F-1，不启动 P6-E。
