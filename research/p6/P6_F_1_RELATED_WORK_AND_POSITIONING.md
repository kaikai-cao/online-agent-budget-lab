# P6-F-1 — Related Work and Paper Positioning

Stage: **P6-F-1 (R2)**
Status: **READY_FOR_INDEPENDENT_REVIEW**
Parent (R2): `3f15ba7ac0ed80e1412233030c0ba7a7ae58ba03` (P6-F-1-R1)
R1 commit: `3f15ba7ac0ed80e1412233030c0ba7a7ae58ba03`
初版基线（非当前基线）: `02fac0613b10085d3ef3d9b86674e936384f2751` (P6-F-0-R1)
Scope: literature review and positioning. One document; no source, protocol, experiment or
earlier report was modified.

状态标签沿用 P6-A：`VERIFIED` / `REPORTED` / `DESIGNED` / `NOT_VERIFIED` / `NOT_CLAIMED`。
文献条目另有证据等级：**F*** = 设计与实验章节均已核查；**F⁻** = 已读开篇与设计/架构
章节，评估章节未到达；**A** = 仅官方摘要与元数据页；**S** = 仅检索与二次引用。
本阶段无逐字全文（F）；五篇达到 F*（设计与实验均已核查），三篇 F⁻，五篇 A，两篇 S，
逐篇的已读位置与实验摘录见 §9.3。
第 3 节的矩阵仍按"证据能支撑到什么程度"填写，证据不足处一律 `UNKNOWN`。

---

## 1. Research Scope

本阶段回答四个问题：

1. 现有研究在 ZKP 访问控制、委托与能力安全、多 Agent 安全、可验证 Agent 执行四类工作中
   分别解决了什么。
2. 本系统补上的具体是哪一段，而不是重复了哪一段。
3. 哪些候选贡献属于已有技术的组合应用，哪些属于本系统实现的机制，哪些只是设计。
4. 哪些结论能被现有证据支持，哪些必须写成限制。

不回答：本工作是否是"首次"提出某个概念。相关工作中未检索到同类组合，只能作为
`NOT_CLAIMED` 的观察，不作为贡献依据（任务包 §6 明确禁止以"没人做过"作为唯一依据）。

---

## 2. Related Work

### 2.1 ZKP-based Access Control

| 工作 | 技术路线 | 解决的问题 | 与本系统的关系 |
| --- | --- | --- | --- |
| zk-creds（S&P 2023）`[1]` | 用通用 zkSNARK 把既有身份文档转成匿名凭证，凭证签发写入透明度日志 | 无需签发方持签名密钥；支持凭证与访问条件的即席组合 | 解决"证明我满足某条件"，不涉及多个主体的**同一任务归属**；本系统不重造匿名凭证 |
| zkLedger（NSDI 2018）`[2]` | 加法同态承诺 + 零知识证明，使账本对参与方可见、对审计方可验证 | 隐私与可审计性的同时满足 | 说明 ZKP 可用于**可验证审计**；本系统的 B318 分配状态证明与之目标不同（状态绑定而非金额审计） |
| Prezta（USENIX Security 2026）`[3]` | 在客户端 zkVM 内执行 XACML 策略，产出可被边缘设备快速验证的授权证明 | 去掉中心化策略网关，把零信任扩展到边缘 | 最接近的"策略执行的证明"，但对象是单次策略求值；本系统证明的是**跨主体关系**与委托非扩张 |

共同点：ZKP 在这些工作里承担"用一个短证明替代对数据的信任"。差异在于被证明的命题：
单主体资格 `[1]`、账目一致性 `[2]`、策略求值 `[3]`，而本系统是"两个主体的授权关系
共同属于同一 Root Task 且各自委托未扩张"。

### 2.2 Delegation and Capability Security

| 工作 | 技术路线 | 解决的问题 | 与本系统的关系 |
| --- | --- | --- | --- |
| Macaroons（NDSS 2014）`[4]` | 链式 HMAC + 上下文 caveat | 去中心化、可衰减的委托凭证 | 本系统采用同一思想（委托只能收窄）但在**电路内**约束四维 scope 子集，而非在凭证上追加 caveat；两者是不同层次的机制 |
| SPKI/SDSI（RFC 2693, 1999）`[5]` | 授权证书 + `(propagate)` 委托位 | 委托链、深度限制、授权组合 | 提供了"委托可传播但可限制"的经典语义；本系统的 `DelegationState`（depth/remaining/expiry/policy/cost）是其工程化实例 |
| 可委托匿名凭证（Mercurial Signatures，ASIACRYPT 2024）`[6]` | 可重随机化签名，委托链对验证者隐藏中间签发者 | 多级签发下的隐私 | 解决的是**签发权**的委托与匿名性；本系统只做单跳 ParentDelegation，不涉及匿名委托链 |
| OAuth 2.0 Token Exchange（RFC 8693）`[7]` | 令牌交换、`act` 声明表示代理链 | 代表他人行事的可审计链 | 提供了代理身份的行业实践；本系统把"代表谁"固化为 Parent commitment，在证明公共输入中检查 |
| 对象能力模型（Miller, 2006）`[8]` | 能力即引用，权限随引用传递 | 以不可伪造引用取代 ACL 检查 | 概念上与本系统的"能力不扩张"一致；差异是这里的引用由 ZKP 与承诺承载，而非进程内对象 |

共同点：委托安全的核心命题是**权限不扩张**与**身份可追溯**。本系统的贡献不在提出新的
委托语义，而在于把该语义放进一份可被独立验证的证明里，并在组合层核对两份委托的
Parent 相同、Child 不同。

### 2.3 Multi-Agent Security

| 工作 | 技术路线 | 解决的问题 | 与本系统的关系 |
| --- | --- | --- | --- |
| AgentDojo（NeurIPS 2024 D&B）`[9]` | 97 个任务、629 个安全测试用例的可扩展评测环境 | 度量 LLM Agent 在不可信数据下的鲁棒性 | 评测的是**提示注入**类风险；本系统的攻击矩阵评测的是**授权与绑定**类风险，二者互补，不可互相替代 |
| CaMeL（2025）`[10]` | 从可信查询中抽取控制流/数据流，用能力约束工具调用 | 让不可信数据无法影响程序流 | 与本系统同属"系统层防护"，但 CaMeL 的能力在进程内策略引擎中执行；本系统在密码学证明 + 签名清单上执行，并在派发前拒绝 |
| Authenticated Delegation（2025）`[11]` | 扩展 OAuth 2.0 / OIDC 与 VC，表达"Agent 代表谁" | Agent 授权、可审计的委托链 | 与本系统目标最接近的**身份层**方案；它不要求证明，也不做多主体的证明组合 |
| Agentic JWT（2025）`[12]` | 双面向 intent token、链式委托断言、PoP 密钥 | 绑定动作与用户意图、防重放与冒充 | 同样把"意图"绑定进令牌；差异是本系统用 Groth16 证明约束委托非扩张，而非用哈希与签名断言 |

共同点：多 Agent 安全当前有两条主线——**内容层**（注入与数据流，`[9][10]`）与
**授权层**（身份与委托，`[11][12]`）。本工作位于授权层，且进一步要求"多个主体属于
同一任务"这一跨主体条件。

### 2.4 Verifiable Agent Execution

| 工作 | 技术路线 | 解决的问题 | 与本系统的关系 |
| --- | --- | --- | --- |
| zkLLM（CCS 2024）`[13]` | 为 LLM 推理设计的专用 ZK 证明（tlookup、zkAttn） | 证明输出确实由某模型产生 | 证明的是**计算过程**；本系统不证明推理，只证明授权状态与关系 |
| zkAgent（CCS 2026）`[14]` | one-shot transcript proof，端到端覆盖推理与工具观测 | 完整 Agent 执行轨迹的可验证性 | 与本系统正交：zkAgent 保证"执行是真的"，本系统保证"这次协作被授权" |
| VET（2025）`[15]` | Verifiable Execution Traces，组合 Web Proofs / TEE / 简洁证明 | 与 Host 无关的 Agent 输出认证 | 提供可组合证明机制的框架；本系统的组合是**同层多证明**（三证明 × 两组），不是异构证明的组合 |

共同点：这一方向把"信任执行方"替换为"验证证明"。本系统借用了其底层原语（Groth16），
但把被证明的对象从"计算正确"移到"授权关系正确"。这也是本文与可验证执行工作最需要
在论文中讲清的分界。

### 2.5 小结：已有工作解决了什么

- 单主体资格与匿名凭证已成熟（`[1][2][6]`）。
- 委托衰减有成熟的语义与工程实践（`[4][5][7][8]`）。
- Agent 身份与代表关系已有标准化的初步方案（`[11][12]`）。
- Agent 执行的可验证性已有专门证明系统（`[13][14][15]`）。
- **未检索到**把"多个主体的独立授权证明 + 同一 Root Task 归属 + 跨主体关系检查"
  作为组合验证对象的工作。该观察为 `NOT_CLAIMED` 级（检索范围有限，且未读全文）。

---

## 3. Comparative Analysis

判断依据：本系统一列来自已批准的 P6 文档与代码；外部系统一列基于官方摘要与
§9.4 记录的部分全文（证据等级 F⁻ / A）。填表规则：

- `否（模型外）`：其系统描述本身是单主体/单请求结构，该机制在架构上没有位置；
- `部分`：存在相近机制但目标不同，必须给出区别；
- `UNKNOWN`：摘要与已读部分没有足够信息，**不得**据此写成"不支持"。

| 维度 | 本工作（P6） | zk-creds `[1]` | Prezta `[3]` | Macaroons `[4]` | SPKI `[5]` | Auth. Delegation `[11]` | Agentic JWT `[12]` | CaMeL `[10]` | zkAgent `[14]` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B1 Agent 身份与任务身份是否绑定 | 是（R_auth PI[3]/[4]/[15]，`VERIFIED`） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | 部分（Agent ↔ 人类用户，无任务引用） | 部分（动作 ↔ 用户意图，非任务标识） | `UNKNOWN` | `UNKNOWN` |
| B2 委托关系是否密码学验证 | 是（电路内四维非扩张，`VERIFIED`） | `UNKNOWN`（无委托概念） | `UNKNOWN` | 是（HMAC 链，非 ZK） | 是（证书签名） | 是（签名令牌） | 是（签名断言） | `UNKNOWN`（进程内能力，非密码学验证） | `UNKNOWN` |
| B3 多 Child 是否绑定到同一 Root Task | 是（Manifest + Authority 双次核验，`VERIFIED`） | `UNKNOWN` | 否（单请求单决策） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN`（有代理链，无任务标识） | `UNKNOWN`（链式断言，无同一任务条件） | 否（单 Agent 数据流） | 否（单条执行轨迹） |
| B4 是否验证多个主体各自的授权证明 | 是（两组三证明，真实 CLI，`VERIFIED`） | 部分（同一持有者的多凭证组合，非多主体） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` |
| B5 是否有可信 Root Task Mapping Authority | 是（`issue`/`lookup`/`verify_proof_pi2`，`VERIFIED`） | 部分（透明度日志作签发事实来源，非任务映射） | `UNKNOWN`（策略与 IdP 为信任方，无映射表） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN`（OP 为信任方，非任务权威） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` |
| B6 是否有独立跨证明组合验证 | 是（组间跨组检查，输出 ACCEPT/REJECT，`VERIFIED`） | 部分（blind Groth16 私有链接多条证明，非授权关系组合） | 否（单次策略求值一处证明） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | 否（单条端到端聚合证明） |
| B7 是否有真实执行路径上的拒绝派发机制 | 是，但 fail-closed（`VERIFIED` 为拒绝行为） | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | 是（PoP/策略阻断，非同一机制） | 是（工具调用策略） | `UNKNOWN` |

必须同时写明矩阵不能支撑的推论：

- 该矩阵比较的是**机制维度**，不是安全性强弱。某系统在 B3 为"否"不代表它更差，
  而是它的系统描述里没有该位置（例如 Prezta 的判定单位是一次请求而不是一次协作）。
- 本系统在 B4–B6 的"是"，是"实现了并测过"，不是"证明了安全"；`VERIFIED` 指代码与测试，
  不指形式化保证。
- 外部系统的 `UNKNOWN` 一律保留。论文正文若要对某个系统作更强断言，必须补读全文并
  记录章节，否则不得改写成"不支持"。

---

## 4. Research Gap and Problem Positioning

### 4.1 缺口的三段结构

1. **单证明层**：Groth16 能约束一份证明内部的字段关系（`[13][14]` 已证明该层可工程化）。
2. **身份层**：OAuth/VC 类方案能表达"Agent 代表谁"（`[11][12]`），但不要求对该声明
   提供可验证计算。
3. **关系层**：把"两个主体属于同一任务、各自委托未扩张、彼此绑定一致"表达为可独立
   验证的对象。本次检索（15 篇、四方向、摘要与部分全文）**未发现**以该关系为验证对象的
   工作；同时，相邻能力确实分散存在（多凭证组合 `[1]`、委托链 `[4][5]`、代理身份
   `[11][12]`）。因此这一层只能表述为"未被现有工作以组合方式覆盖"的观察，
   标 `NOT_CLAIMED`，不能写成"不存在"。

本工作定位在第 3 层：不发明新原语，而是把第 1、2 层的能力组合成一个可判定的关系验证对象。
该定位的强度来自"能做什么 + 做了什么 + 测到什么"，而不来自"别人没做过"。

### 4.2 为什么组合本身不是平凡工作

必须先把两个层次分开，否则会把组内检查误读成跨 Agent 检查。

**第一层：单个 Child 的三证明组合（组内）**

- 3 次独立 Groth16 验证（O2、R_auth、B318 各一次，各自独立的 prepared VK）；
- 6 项公共输入等式：O2 的 `request_commit` / `policy_version` / `op_digest` 对应
  R_auth 的 `PI[7]/[8]/[9]`，R_auth 的 `PI[10]/[7]/[11]` 对应 B318 的 `PI[0]/[1]/[2]`；
- 1 项外部锚点比较：R_auth `PI[12]` 必须等于受信任 `ResourceEdgeRoot` 承诺。

**第二层：两个 Child 之间的关系组合（组间）**

- Root Task 相同、Parent identity 相同；
- Child identity、Subtask、Assignment 三者分别不同（否定性条件）；
- Manifest 的 participant 集合封闭，每个 Child 的 operation id 与请求指纹与自身 bundle 一致；
- Authority 对两个 Child 各做一次独立核验。

据此，把贡献写成"三份 Groth16 证明加一个 Python Verifier"错在三处：

- 组内的 6 项等式与 1 项锚点必须先由每组的验证器保证，否则三份各自有效的证明可以
  拼成任何组合；
- 组间的**否定性条件**（三者互不相同）无法由任何单份证明或任何单组验证给出，只能由
  组合层检查；
- 任务归属的**真实性**不能靠签名字段自证，必须由独立权威的持久化状态核验
  （`A-06` 的映射冲突即为该层的真实测试）。

这三件事都不属于新密码学，但也不是"调用一下库"。论文表述时必须始终指明某一检查属于
哪一层，尤其不能把"6 项等式 + 1 项锚点"说成跨 Agent 关系检查。

### 4.3 论文定位（一句话）

> 在既有的 ZKP 授权与委托语义之上，本工作给出并评估了一种**跨主体协作授权的组合
> 验证机制**：以可信 Root Task 映射为真实性来源、以签名 Manifest 声明参与者与绑定、
> 以两组真实 Groth16 三证明的独立验证 + 跨组关系检查产出 `ACCEPT`/`REJECT`，
> 并在派发前以 fail-closed 方式阻断。

---

## 5. Proposed Contributions

按任务包要求分四类。类别本身就是对"创新性"的约束。

### 5.1 已有技术的组合应用（不计为创新）

| 技术 | 来源 | 在本系统中的用法 |
| --- | --- | --- |
| Groth16 证明与验证 | 经典 zkSNARK | 三证明验证的底层原语 |
| 链式委托/衰减思想 | `[4][5][8]` | 电路内四维 scope 非扩张 |
| 令牌表达代理关系 | `[7][11][12]` | Manifest 的 participant / parent 字段 |
| 签名清单 + pinned key | 通行工程实践 | 协作声明与签名者固定 |
| 单元测试与攻击矩阵方法 | 通用安全工程 | 47 行攻击矩阵 |

论文不得把上述任一项写成本文首次提出。

### 5.2 本文实现的系统机制（`VERIFIED`，可写为贡献）

1. **Root Task 的可信映射与证明公共输入绑定**：`issue`/`lookup`/`verify_proof_pi2`
   三者构成"引用 → 承诺 → 证明 PI[2]"的独立核验链，重复签发被拒绝。
2. **双 Child 协作的 Manifest 绑定**：参与者集合、parent identity、每个 Child 的
   operation id 与请求指纹被签名并逐项比对。
3. **双组 O2 / R_auth / B318 真实 Groth16 组合验证**，分两层表述：
   组内——每组 3 次独立 Groth16 验证 + 6 项公共输入等式 + 1 项 `ResourceEdgeRoot` 锚点；
   组间——两组结果之间的 Root Task / Parent 一致性、Child / Subtask / Assignment
   互异与 Manifest 绑定比对，最终输出 `ACCEPT`/`REJECT`。组内等式与锚点**不属于**
   跨 Agent 关系检查。
4. **多主体任务/身份/授权关系一致性检查**（组间层）：Parent 相同、Child 不同、
   Subtask 不同、Assignment 不同、参与者集合封闭。
5. **组合判定与派发授权的边界分离**：组合层给结论，派发层无条件拒绝，证据维度三态记录。

### 5.3 本文经过实验验证的安全性质（`VERIFIED`，但仅限指定攻击集合）

- Manifest 信封类攻击在 0 次证明验证下被拒（13 例）。
- 跨 Agent 证明嫁接被拒（`P-11`/`P-12`）；跨 config 使用被拒（`P-05`）。
- 纯绑定攻击在两份证明都 `VALID` 时仍被拒（`E-01`…`E-03`）。
- 未知/撤销映射在两组证明 `VALID` 后被权威拒绝（`A-01`/`A-04`）。
- 快照不可变：调用中篡改映射不能改变已验证字节（`E-05`）。

表述规范：写"在 47 例矩阵中，39 例被拒绝，拒绝层分布为 …"，不写"防御了 46 次攻击"。

### 5.4 尚未完成、不能声称的能力（`NOT_CLAIMED` / `DESIGNED`）

- C8 委托真实性（registry 验签、窗口、撤销）未接入派发路径。
- 派发门为 `FAIL_CLOSED`，非"已验证的授权判断"。
- 双组组合验证未接入完整 Runtime E2E。
- nonce 一次性消费、跨库原子性、外部效果原子性未闭环。
- 仅两 Child、单跳委托；未做 Halo2 对比。
- 无形式化 soundness / ZK 证明。

### 5.5 贡献的一句话表述（供论文摘要使用）

> 本文不提出新的证明系统，而是提出并评估了一种把**多主体授权关系**变成可验证对象的
> 组合机制，并给出其在真实证明、真实攻击矩阵与正式性能实验下的行为。

---

## 6. Research Questions

四个问题都能被现有系统与实验回答。证据列引用已批准文档。

| RQ | 问题 | 主要证据 | 能回答到什么程度 |
| --- | --- | --- | --- |
| RQ1 | 多 Agent 协作授权中，如何建立 Root Task、Child Task 与 Agent 身份之间的可验证绑定？ | §5.2 第 1、2、4 项；`root_task_mapping_authority.py`；C1–C13 中的 C1–C6、C9、C12 实现子集；D-03/D-04/D-05 的组件测量 | 给出一个具体可运行的绑定结构；不证明其唯一性或完备性 |
| RQ2 | 多组独立 ZKP 的组合验证能够检查哪些跨主体一致性条件？ | 组内：3 次独立验证 + 6 项公共输入等式 + 1 项 `ResourceEdgeRoot` 锚点；组间：Root Task / Parent 相同、Child / Subtask / Assignment 互异、Manifest 绑定；拒绝证据 `M-09`、`A-02`、`E-01`…`E-03`、`A-01`、`A-04` | 给出"组内"与"组间"两张条件清单及其拒绝证据；不覆盖三组以上，也不把组内等式算作跨主体条件 |
| RQ3 | 不同攻击场景下，组合验证与派发边界能否可靠拒绝不合法请求？ | 47 行矩阵：39 `REJECT`、7 `ACCEPT`（7 例随后全部被派发门拒绝）、1 `NOT_APPLICABLE` | 对指定攻击集合给出拒绝位置；不覆盖 C8、重放、跨库回滚 |
| RQ4 | 多证明验证与协作授权机制引入多少额外开销？ | D-02/D-01 = 2.0233 [1.9966, 2.0450]；D-06/D-01 = 2.0818 [2.0576, 2.1009]；组件合计 1 117.800 µs | 给出该环境下的倍率与组件成本；不含 E2E、并发、跨机 |

RQ 的写法约束：问题必须是"如何/能否/多少"，不能预设答案；不得提出当前实验无法回答的
问题（如"本机制是否对所有多 Agent 系统安全"）。

---

## 7. Limitations and Non-Claims

### 7.1 系统限制（与 P6-F-0 §F 一致）

1. C8 委托真实性未集成。
2. 派发门 `FAIL_CLOSED`，拒绝合法协作同样是预期行为。
3. 未接入完整 Runtime E2E（`RuntimeProofGate` 未与组合器接线）。
4. nonce 一次性消费未实现。
5. 跨数据库原子性与回滚边界未解决。
6. 外部执行效果原子性未证明。
7. 模型冻结：两 Child + 一 Parent + 一 Root Task + 单跳委托。
8. 未做 Halo2 对比。

### 7.2 本文与既有方向的关系（不可含糊）

- 与**传统 IAM**：本系统不替代认证与目录服务，只在其上增加"可验证的委托关系"。
- 与 **Capability Security**：思想同源（权限不扩张），实现层次不同（证明 vs 进程内引用）。
- 与 **ZKP Access Control**：`[1][2][3]` 证明单主体资格或策略求值；本文证明主体间关系。
- 与 **Verifiable Execution**：`[13][14][15]` 证明计算；本文证明授权。二者正交，
  理想系统需要两者同时成立。

### 7.3 文献层面的限制

- 15 篇中五篇（`[2][3][9][10][13]`）达到 F*：设计与实验章节均已核查，环境、指标与结果
  记录在 §9.3.2；五篇为 F⁻，其余为 A 或 S。
- 因此第 3 节矩阵中的 `UNKNOWN` 一律保留，不擅自写成"不支持"；"否（模型外）"只用于
  其系统描述本身为单主体/单请求结构的情形。
- 不同论文的实验数值不可横向比较：证明对象、实现语言、硬件均不同（§9.3.2 已逐条注明）。
- 检索以英文顶会与 arXiv 为主，未系统覆盖中文期刊与工业标准文档（除 RFC 外）。
- 未做系统性文献计量，故"未检索到同类工作"不是"不存在同类工作"。

---

## 8. Bibliography

按第一作者字母序。每条注明核查方式与证据等级。

| # | 文献 | 核查 | 等级 |
| --- | --- | --- | --- |
| [1] | Michael Rosenberg, Jacob White, Christina Garman, Ian Miers. *zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure.* IEEE Symposium on Security and Privacy (S&P), 2023. DOI 10.1109/SP46215.2023.10179430. | 作者与单位核对自论文首页 PDF；DOI 取自 IEEE Xplore 条目；正文 §1–§2.1 已读 | F⁻ |
| [2] | Neha Narula, Willy Vasquez, **Madars Virza**. *zkLedger: Privacy-Preserving Auditing for Distributed Ledgers.* USENIX NSDI 2018. | USENIX 官方论文 PDF 首页作者行（第三作者 Madars Virza）；设计与实验：§3–4、§4.5、§7.1–7.2（p10–p12） | F* |
| [3] | Zhongjing Wei, Osaid Muhammad Ameer, Yupeng Zhang, Nikita Borisov. *Prezta: Provable Remote Execution of Zero-Trust Authorization using SNARKs.* USENIX Security Symposium 2026. | USENIX 论文 PDF：摘要、§1、§1.1、§2.1–2.2、§4.1.5–4.2、§5（含 §5.2 消融），p10/p13 | F* |
| [4] | Arnar Birgisson, Joe Gibbs Politz, Úlfar Erlingsson, Ankur Taly, Michael Vrable, Mark Lentczner. *Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud.* NDSS 2014. DOI 10.14722/ndss.2014.23212. | NDSS 2014 programme 与 Chalmers 版本记录（含 DOI） | A |
| [5] | Carl Ellison, Bill Frantz, Butler Lampson, Ronald Rivest, Brian Thomas, Tatu Ylönen. *SPKI Certificate Theory.* IETF RFC 2693, 1999. | ietf.org RFC 正文；委托位 `(propagate)` 语义取自原文 §3.3/§4 | A |
| [6] | Scott Griffy, Anna Lysyanskaya, Omid Mir, Octavio Perez Kempner, Daniel Slamanig. *Delegatable Anonymous Credentials from Mercurial Signatures with Stronger Privacy.* ASIACRYPT 2024. | Springer 会议录条目（含作者与摘要）；文中引用 Crites & Lysyanskaya (CT-RSA 2019) 前作 | A |
| [7] | Michael Jones, Anthony Nadalin, Brian Campbell, John Bradley, Chuck Mortimore. *OAuth 2.0 Token Exchange.* IETF RFC 8693, 2020. | RFC 编号与标题为通行标准引用；本轮未逐字重读 | S |
| [8] | Mark S. Miller. *Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control.* PhD thesis, Johns Hopkins University, 2006. | 对象能力模型的标准引用；本轮未重新检索原始 PDF | S |
| [9] | Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, Florian Tramèr. *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.* NeurIPS 2024 Datasets & Benchmarks. | NeurIPS proceedings PDF：首页作者行、§3.3–3.4、§4.1–4.2，p6–p8 | F* |
| [10] | Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, Florian Tramèr. *Defeating Prompt Injections by Design (CaMeL).* arXiv:2503.18813, 2025. | arXiv v2：§1–§3、§5 策略执行、§6 Evaluation 与 §6.1.1（p11）；77%/84% 同时见于 v2 摘要与 §6 | F* |
| [11] | Tobin South, Samuele Marro, Thomas Hardjono, Robert Mahari, Cedric Deslandes Whitney, Dazza Greenwood, Alan Chan, Alex Pentland. *Authenticated Delegation and Authorized AI Agents.* arXiv:2501.09674, 2025. | arXiv v1 全文开篇：作者行、摘要、§1 引言；未见多主体证明组合的定义 | F⁻ |
| [12] | Abhishek Goswami. *Agentic JWT: A Secure Delegation Protocol for Autonomous AI Agents.* arXiv:2509.13597, 2025. | arXiv v1 正文 §2 相关工作与 §3–§4 设计描述；摘要声明功能级阻断与亚毫秒开销，并说明完整性能与安全评估将发表于后续期刊版本 | F⁻ |
| [13] | Haochen Sun, Jason Li, Hongyang Zhang. *zkLLM: Zero Knowledge Proofs for Large Language Models.* ACM CCS 2024. DOI 10.1145/3658644.3670334. | ACM DL 条目（DOI 与作者）；设计与实验：§4–§6、§7.3、Table 1、Fig 5（p11–p13），硬件见 p11 | F* |
| [14] | Lizheng Wang, Hancheng Lou, Chongrong Li, Yu Yu, Yuncong Hu. *zkAgent: Verifiable LLM Agent Execution via One-Shot Transcript Proofs.* ACM CCS 2026. DOI 10.1145/3830454.3846564. | ACM DL 条目 + 两位作者主页交叉确认；IACR ePrint 2026/199 的 PDF 被站点人机校验拦截，未能取得全文 | A |
| [15] | Artem Grigor, Christian Schroeder de Witt, Simon Birnbach, Ivan Martinovic. *VET Your Agent: Towards Host-Independent Autonomy via Verifiable Execution Traces.* arXiv:2512.15892, 2025. | arXiv 摘要页（2025-12-17，v1） | A |

等级说明：**F*** 设计与实验章节均已核查（未逐字通读全文）；**F⁻** 已读开篇与设计/架构，
评估章节未到达；**A** 官方摘要与元数据页；**S** 仅检索与二次引用。本阶段无 F。

补充：`[9]` 的作者行已在 proceedings PDF 首页逐名核对，与此前一致。`[2]` 的第三作者
已按 USENIX 官方 PDF 更正为 Madars Virza。

---

## 9. Evidence and Verification Notes

### 9.1 核查方法

1. 对每篇文献先用检索定位官方页面（USENIX / ACM DL / Springer / arXiv / IETF）。
2. 对 arXiv 条目先取摘要页确认标题、作者、提交日期，再取 PDF 正文读取设计与评估部分。
3. 对会议论文取会议 programme 或 proceedings 页，确认会议名与年份；可取的取论文 PDF 首页。
4. DOI 只在页面上明确出现时写入；未出现则不编造。
5. 所有判断标注证据等级（F* / F⁻ / A / S），本阶段无 F。

### 9.2 与已批准 P6 文档的一致性核对

| 项 | 本文引用值 | 来源 | 一致性 |
| --- | --- | --- | --- |
| 47 行矩阵分解 | 7 ACCEPT / 39 REJECT / 1 NOT_APPLICABLE；派发 46 REFUSED / 1 N.A. / 0 PERMITTED | `P6_C_2_3_MA09_ATTACK_VALIDATION.md` | 一致 |
| 快照维度 | `E-05` 属 snapshot，不计入 composition | `P6_F_0_PAPER_CLAIM_AND_EVIDENCE_MATRIX.md` §D.2 | 一致 |
| 配对倍率 | 2.0233 / 2.0818 | `P6_D_3_FORMAL_PERFORMANCE_REPORT.md` | 一致 |
| 组件成本 | 1 117.800 µs（89.000 + 2×500.100 + 28.600） | 同上 §8 | 一致 |
| 限制清单 | 8 项 | `P6_F_0…` §F | 一致 |
| 组内/组间分层 | 6 项等式 + 1 项锚点属组内；跨主体条件属组间 | `P6_F_0…` §B、`P6_C_2_3…:239-249` | 一致 |

### 9.3 全文与实验章节核查记录（R2 扩充）

只记录**实际读到的位置**。被截断或未到达的地方如实写出，不以摘要替代。

#### 9.3.1 设计与架构

| 文献 | 已读位置 | 核实到的设计要点 | 等级 |
| --- | --- | --- | --- |
| zk-creds `[1]` | 首页作者行；§1.1；§1.2；§2、§2.1 | 凭证写入公告板/透明日志的 Merkle 叶子，发行方无需签名密钥；`zk-supporting-documentation`；blind Groth16 私有链接多证明 | F⁻（实验章节未到达） |
| Prezta `[3]` | 首页；摘要；§1；§1.1；§2.1–2.2；§4.1.5–4.2 | 策略编译为 Rust 在 RISC Zero zkVM 内执行；只用 SNARK 可靠性与简洁性；安全性归约到 knowledge soundness + 签名不可伪造 | F* |
| CaMeL `[10]` | 首页；摘要；§1；§2；§3；§5（策略执行段） | 可信查询抽控制流/数据流；隔离 LLM 只处理数据；工具调用前用能力执行策略，违规即阻断 | F* |
| Authenticated Delegation `[11]` | 首页作者行；摘要；§1 | OAuth/OIDC + VC 的 Agent 委托令牌；自然语言权限转可审计配置 | F⁻ |
| Agentic JWT `[12]` | §2；§3；§4.4 | 校验和哈希身份、链式委托断言、每 Agent PoP 密钥、shim 约束同进程代签 | F⁻ |
| AgentDojo `[9]` | 首页；§3.3–3.4；§4.1–4.2 | 动态评测环境；注入攻击可插拔；三指标定义 | F* |
| zkLedger `[2]` | §3–4（协议与审计）；§4.5 优化 | 同态承诺 + NIZK，审计协议按 map/reduce 组合 | F* |
| zkLLM `[13]` | §4–6（tlookup、zkAttn）；§7.2–7.3 | 专用非算术运算论证与注意力证明 | F* |
| zkAgent `[14]` | ACM DL 摘要；作者主页 | one-shot transcript proof；推理管线与工具观测绑定 | A（ePrint 被人机校验拦截） |

#### 9.3.2 实验章节（本轮新增核查）

五篇达到"方案设计 + 实验部分已核查"。环境、指标、结果均摘自正文实验章节，并注明页码；
不同论文的绝对数值**不可直接横向比较**（证明对象与实现语言不同）。

| 文献 | 实验环境 | 指标与基线 | 核心结果 | 与本文研究问题的关系 | 章节/页 |
| --- | --- | --- | --- | --- | --- |
| AgentDojo `[9]` | 10 个 LLM 经官方 API 调用（含 GPT-4o、Claude 3.5 Sonnet、Llama 3 70B）；无本地专用硬件 | Benign Utility、Targeted ASR、Utility under attack；95% CI（Table 3）；基线为无防护与四种已有防御 | 能力越强的模型越易被攻破（逆缩放）；攻击下绝对效用损失 10%–25%；"Important message" 优于既有注入（Fig 8）；注入置于工具响应尾部时对 GPT-4o 平均成功率最高约 70%；攻击者知识消融见 Table 2 | 提供"攻击有效性如何度量"的对照。本文 47 行矩阵测的是授权/绑定层，不是注入层，二者不可互相替代 | §3.4、§4.1、§4.2；p6–p8 |
| zkLedger `[2]` | 微基准：12 核 i7-X980 3.33 GHz、24 GB、Ubuntu 16.04、Go 1.9；分布式：12 台 VM（各 4 核 Xeon E5-2640 2.5 GHz、24 GB） | 各证明组件的创建/验证耗时与字节数；随银行数增长的交易创建与验证时间；审计开销 | Table 1：承诺 0.5 ms/64 B、一致性 0.7–0.8 ms/224 B、析取 0.9 ms/288 B、范围证明 4.7 ms 创建 / 3.5 ms 验证 / 3936 B；20 家银行时单笔创建或验证 < 200 ms；12 核带来 2.8× 加速 | 说明"多参与方 + 证明"的系统成本随参与方线性增长，与本文组件成本测量的关注点同类，但对象是账本审计而非授权关系 | §7.1–7.2；p10–p12 |
| zkLLM `[13]` | 12 核 AMD EPYC 7413（2.65 GHz，128 MB L3）、NVIDIA A100 40 GB | 承诺时间与大小、prover 时间、proof 大小、verifier 时间、内存、C4 困惑度（量化前后） | Table 1：OPT-125M 73.9 s / 0.342 s / 141 kB；OPT-13B 713 s / 3.71 s / 160 kB；LLaMa-2-13B 803 s / 3.95 s / 188 kB；内存最高 23.1 GB；Fig 5 给出序列长度 128–4096 的证明时间变化 | 量级对照：推理证明是秒级、验证 0.3–4 s；本文测的是授权证明验证（毫秒级）。两者证明对象不同，**不能**据此比较证明系统优劣 | §7.3、Table 1、Fig 5；p11–p13 |
| CaMeL `[10]` | 8 个模型经官方 tool-calling API（gemini-2.5-flash/pro、claude-3-5-haiku、claude-sonnet-4、gpt-4.1、o4-mini、o3） | 任务效用与安全性（策略违规/攻击是否达成）；对照为无防护系统 | v2 摘要与 §6：可证明安全地完成 77% 任务（无防护 84%），即效用小幅下降换取"策略违规不可能发生"的保证；违规时阻断工具执行 | 同为系统层防护，但成本落在模型调用与解释器开销上，无密码学验证成本；本文的成本结构与之正交 | §6、§6.1.1；p11 |
| Prezta `[3]` | AWS c7i.4xlarge（16 vCPU Intel Xeon Scalable）等；RISC Zero zkVM | XACML 3.0 一致性用例通过率；prover 时间、proof 大小、verifier 时间；消融（逐项开启优化） | 323/389（83%）用例通过（p10）；proof 238–250 KB、verifier 14–15.5 ms（p13）；消融：朴素实现 1301.7 s → 27.3 s（≈48×）（§5.2） | 最接近的"授权策略证明"系统。其验证为数十毫秒级，与本文单组三证明 P50 27.6 ms 数量级相近，但**对象不同**（一次策略求值 vs 三证明 + 跨证明等式），不可直接比较 | §4.1.5、§5、§5.2；p10、p13 |

尚未完成的部分（如实记录）：zk-creds 的基准章节仍未读到（抓取在 §2.1 截断），
Authenticated Delegation 与 Agentic JWT 的论文本身没有完整实验章节（后者明确说明将发表于
后续期刊版本），zkAgent 全文仍不可得。故这四篇不计入"实验已核查"。

### 9.4 本阶段未做的事

- 未逐字读完任何一篇全文；未做文献计量。
- 未修改任何源码、协议、实验数据或历史报告。
- 未运行测试或实验（纯文档阶段）。
- 未对"是否存在同类工作"作肯定或否定的强断言；§2.5 与 §4.1 的观察标为 `NOT_CLAIMED`。
- 未用摘要中的性能数字替代实验章节；无法取得实验章节的文献一律标注，不计入达标数。

---

## 交付

| 项 | 值 |
| --- | --- |
| Parent (R2) | `3f15ba7ac0ed80e1412233030c0ba7a7ae58ba03` |
| R1 commit | `3f15ba7ac0ed80e1412233030c0ba7a7ae58ba03` |
| 初版基线（非当前） | `02fac0613b10085d3ef3d9b86674e936384f2751` |
| 文件 | 仅修改 `research/p6/P6_F_1_RELATED_WORK_AND_POSITIONING.md` |
| 文献数量 | 15 |
| 覆盖方向 | 4 |
| 设计与实验均已核查 | 5（`[2][3][9][10][13]`，F*） |
| 仅设计已核查 | 3（`[1][11][12]`，F⁻）+ 5 篇 A + 2 篇 S |

**状态：P6_F_1_R2 = READY_FOR_INDEPENDENT_REVIEW**。提交推送后停止，不启动 P6-F-2，不启动 P6-E。

