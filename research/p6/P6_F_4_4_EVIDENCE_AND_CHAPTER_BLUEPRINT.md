# P6-F-4-4-0 — 第 4 章证据核查与写作蓝图

本文件是作者内部证据文档，不进入论文正文、图表标题、图注与脚注。第 1 章至第 3 章已交付的正文保持不动；本阶段不写第 4 章正文，只固定证据、字段映射与写作边界。

内部代号（`O2`、`R_auth`、`B318`、`C8` 等）在本文件中允许出现，用于回源核对；第 9 节给出每个代号对应的论文表述。正文写作时一律使用论文表述，出处见 `P6_F_4_0_CHINESE_JOURNAL_WRITING_SPEC.md` 第 3.2 节禁用清单。

## 0. 方法与标签定义

本阶段是只读核查：没有修改任何电路、Rust、Python、测试或实验数据，也没有运行测试。因此本文件中的证据分为两类来源：本轮直接读源码所得（静态核对），以及历史测试文件与历史报告中声明的结果（未在本轮执行）。

| 标签 | 含义 | 本阶段的判定依据 |
| --- | --- | --- |
| `VERIFIED` | 本轮直接读源码确认的事实 | 源码文件与行号 |
| `REPORTED` | 源码中已编写但本轮未执行的测试所声明的结果，或历史报告记录的结果 | 测试文件、历史报告 |
| `DESIGNED` | 设计中存在、代码中存在接口但未闭合的机制 | 接口与其注释 |
| `NOT_VERIFIED` | 本轮未找到证据 | 检索为空或证据链中断 |
| `NOT_CLAIMED` | 系统明确不作保证的性质 | 源码注释与既有论文非目标 |

一条判据贯穿全文：**测试代码的存在不等于测试通过，历史通过记录也不构成本轮独立验证**。凡涉及"某用例被拒绝"的陈述，本文件一律标注为 `REPORTED`。

## 1. 固定基线与核查范围

### 1.1 基线

| 项目 | 固定值 |
| --- | --- |
| 仓库 | `kaikai-cao/online-agent-budget-lab` |
| Parent | `2b92f085e7b177cbf9be3cac64d908b188711da0` |
| 分支 | `research/p6-f-4-4-0-chapter4-evidence-blueprint` |
| Worktree | `D:\Research\worktrees\p6-f-4-4-0-chapter4-evidence-blueprint` |
| 唯一新增文件 | `research/p6/P6_F_4_4_EVIDENCE_AND_CHAPTER_BLUEPRINT.md` |
| 阶段性质 | `READ-ONLY AUDIT + DOCS ONLY` |

Phase 0 门禁在本轮执行，四项检查全部通过：Parent 可解析为提交对象；目标分支在本地与远端均不存在；目标 worktree 路径不存在且未在 `git worktree list` 中注册；主 worktree 在 `main` 上无未提交改动。分支从固定 Parent 在独立 worktree 中创建，`main`、历史 worktree、既有证据目录均未改动。

### 1.2 核查清单与落点

| 编号 | 核查对象 | 主要文件 | 结论位置 |
| --- | --- | --- | --- |
| A1 | 授权证明 | `experiments/agent_iam_zkp_ac1/src/`、`experiments/o2_agent_iam_integration/src/` | 第 2.1 节、第 3.1 节 |
| A2 | 委托链证明 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs`、`src/native.rs`、`src/host.rs` | 第 2.2 节、第 3.2 节 |
| A3 | 资源状态证明 | `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs`、`p2_5_1_b3_host_boundary/src/lib.rs`、`p2_5_1_b3_e2e_composition/src/lib.rs` | 第 2.3 节、第 3.3 节 |
| B | 组内跨证明绑定 | `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs` | 第 4 节 |
| C | 可信资源根锚定 | `experiments/p2_5_1_c1_resource_edge_root_trust/` | 第 5 节 |
| D | 测试证据 | 四个证明相关 `tests/` 目录 | 第 6 节 |
| E | 第 5 章归属 | `src/online_budget/collaboration_composition.py`、`root_task_mapping_authority.py`、`experiments/p2_5_1_web_proof_adapter/src/root_task_mapping.rs`、两个 Python 测试 | 第 10 节 |

### 1.3 本轮明确未做的事

- 未运行任何 Rust 或 Python 测试。第 6 节所有"拒绝/接受"描述均为 `REPORTED`。
- 未修改、未重新生成任何证明、验证密钥或实验数据。
- 未写第 4 章正文，未修改第 1 至第 3 章正文。
- 未新增安全保证；本文件只把已有机制整理为可核查的证据地图。

## 2. 三类证明的关系、输入、输出与约束

### 2.0 总体关系

一个子智能体提交一个**证明组**，由三份互相独立的关系证明组成：

| 证明 | 论文表述 | 验证对象 | 内部关系 | 逻辑公共输入数 |
| --- | --- | --- | --- | --- |
| `ac1` / `O2` | 授权证明 | 一次请求的授权相关属性 | AC-1 | 5 |
| `R_auth` | 委托链证明 | 从根授权到终端凭据的委托路径与权限范围 | 授权作用域链 | 17 |
| `B318` | 资源状态证明 | 资源分配状态与资源边绑定 | 分配状态成员关系 | 3 |

三点必须先固定，否则第 4 章会写出超出证据的结论。

第一，三份证明是**三个独立关系、三次独立验证**，各自持有独立的验证密钥。验证方不接受证明包提供的验证密钥，也不交叉使用密钥槽位：`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:122-133` 与 `:371-389` 分别把两份、三份验证密钥在构造时预处理为独立字段，`:156-174`、`:255-273`、`:417-442` 各自调用一次 `Groth16::verify_with_processed_vk`。`VERIFIED`。

第二，三份证明**不聚合、不递归**。`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:1-7` 的模块注释明确说明"本 crate 不聚合证明，也不在一个证明内部验证另一个证明"。仓库中不存在递归验证或证明聚合电路。`VERIFIED`。

第三，三份证明**描述的语义不同**，任何一份都不能被另一份替代。授权证明不描述委托路径；委托链证明不描述资源分配状态的真实性；资源状态证明不描述授权是否成立。三者只通过第 4 节的公共字段比较被连成一个组。

### 2.1 授权证明

关系定义在 `experiments/agent_iam_zkp_ac1/src/ac1_circuit.rs`。电路内的承诺链如下（`VERIFIED`，行号取自该文件）：

| 编号 | 电路内约束 | 行号 |
| --- | --- | --- |
| C-A1-1 | `identity_commit = Poseidon(域, member, group, tenant, provider, client, 盲因子)` | 194-206 |
| C-A1-2 | `attribute_commit = Poseidon(域, clearance, 盲因子)` | 207-215 |
| C-A1-3 | `holder_commit = Poseidon(域, holder_secret, 盲因子)` | 216-224 |
| C-A1-4 | `request_commit = Poseidon(域, request_ref, rho_req)`，并等于公开输入 | 225-234 |
| C-A1-5 | `ad = Poseidon(域, 审批摘要, identity_commit, attribute_commit, holder_commit, 授权操作, 授权目标, nonce, 策略版本, request_commit)` | 238-253 |
| C-A1-6 | `approval_tag = Poseidon(域, ad, rho_tag)`，并等于公开输入 | 254-259 |
| C-A1-7 | `op_digest = Poseidon(域, op, target, request_commit, anchor_tag)`，并等于公开输入 | 261-272 |
| C-A1-8 | `nullifier = Poseidon(域, nonce, holder_secret)`，并等于公开输入 | 274-283 |
| C-A1-9 | 策略版本固定为 1 | 91 |
| C-A1-10 | 授权等级取值限于 3、4、5（位分解与两段选择） | 171-179 |
| C-A1-11 | 操作取值限于 1、2；目标取值限于 1、2、3；且 `op` 与 `target` 必须分别等于授权范围内的 `authorized_op`、`authorized_target` | 182-190 |

需要与本章同时陈述的是电路**不约束**什么。`ac1_circuit.rs:16-17` 的注释逐项列出：编码字符串的 SHA-256 原像检查、签发方签名、撤销检查与提供方执行证据，均不在电路内。`VERIFIED`。

链下职责依证据分成三块，强度不同：

| 职责 | 承担者 | 证据 | 标签 |
| --- | --- | --- | --- |
| 审批与凭据的真实性、上下文与有效期窗口 | 锚点签发方 | `experiments/o2_agent_iam_integration/src/ac1_anchor.rs:127-192`：验证审批签名、凭据签名、上下文、有效期交集后才签名锚点 | `VERIFIED` |
| 锚点签名、签发者与密钥固定、公开输入一致性、锚点有效期 | 验证方 | 同文件 `:194-235` | `VERIFIED` |
| 一次性标识的唯一性消费 | 验证方本地状态 | 该目录 `results/e2e/INTERFACE_MAP.md:73` 记为"本地 SQLite + `BEGIN IMMEDIATE` 的实验机制"；跨服务全局防重放明确不作声明（同文件 `:72`） | `REPORTED`（设计存在，非本章证据） |
| 凭据撤销检查 | 未找到实现 | 在 `experiments/o2_agent_iam_integration/` 内检索 `revoc` 无匹配；AC-1 电路注释把撤销列为电路外 | `NOT_VERIFIED` |

因此第 4 章只能写"授权证明约束请求的授权相关属性及其与请求承诺、策略版本、操作摘要之间的关系"，不能写"授权证明证明该请求获得批准"。签发事实由锚点签发方的签名承担，属于外部信任基础，不属于该证明的语义。

### 2.2 委托链证明

关系定义在 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/circuit.rs`，公开输入结构定义在 `src/native.rs`。电路注释（`circuit.rs:1-9`）声明其范围恰好为 17 个逻辑公共输入。`VERIFIED`。

结构常量（`native.rs:16-22`、`:51`）：

| 常量 | 取值 | 含义 |
| --- | --- | --- |
| 最大委托深度 | 4 | 允许的委托层数上界 |
| 凭据槽位数 | 5 | 深度上界加一，固定形状 |
| 资源集容量 | 8 | 每个作用域内资源槽位 |
| 操作论域 | 2 | 操作枚举 |
| 目标论域 | 3 | 目标枚举 |
| 角色论域 | 2 | 角色枚举 |
| 资源边树深度 | 8 | 资源边映射的固定深度 |

电路内约束按族归纳如下（`VERIFIED`）：

| 编号 | 约束族 | 内容 | 行号 |
| --- | --- | --- | --- |
| C-RA-1 | 根授权锚点 | `root_authorization_commit = Poseidon(域, 模式, 根主体, 根作用域承诺, 根委托状态承诺, 根签发者, 根纪元, 根 nonce)`，并等于公开输入 | 649-678 |
| C-RA-2 | 根状态初值 | 路径深度为 0、策略版本为 1、最大深度为正且不超过上界、剩余深度等于最大深度 | 680-693 |
| C-RA-3 | 根凭据一致 | 首个凭据的主体、签发者、纪元、nonce、作用域与状态逐字段等于根开合 | 714-763 |
| C-RA-4 | 链的连续性 | 子凭据的父凭据字段与委托边的父凭据字段**分别**等于上一凭据承诺；父主体、子主体、父作用域、子作用域逐项对应 | 832-871 |
| C-RA-5 | 作用域非扩张 | 操作、目标、角色按位包含；资源集按元素包含 | 212-264、873-875 |
| C-RA-6 | 委托状态转换 | 路径深度加一、剩余深度减一、最大深度不变、有效期不增、单次成本上限不增、策略版本不变且为 1 | 541-614 |
| C-RA-7 | 终端凭据选择 | 最后一个激活凭据由选择子导出终端承诺、执行主体、直接父主体、成本上限与作用域 | 884-935 |
| C-RA-8 | 任务绑定 | 根任务承诺等于公开输入；子任务、分配、任务承诺按 Poseidon 链重算并等于公开输入 | 938-940、1022-1067 |
| C-RA-9 | 终端作用域成员关系 | 操作、目标、角色按位成员；资源承诺命中至少一个激活资源槽位 | 973-1011 |
| C-RA-10 | 成本上界 | 请求成本不超过终端单次成本上限，且按 u64 检查 | 1013-1020 |
| C-RA-11 | 请求体开合 | 请求体 Poseidon 链覆盖任务、分配、终端凭据、执行主体、分配状态、操作、目标、资源、边标识、参数摘要、请求成本、执行 nonce 与锚点标签，结果等于请求引用 | 1116-1137 |
| C-RA-12 | 与授权证明对齐的重算 | 由请求引用与随机量重算请求承诺；由操作、目标、请求承诺与锚点标签重算操作摘要；策略版本固定为 1 | 1139-1165 |
| C-RA-13 | 资源边绑定重算 | `Poseidon(域, 模式, 请求承诺, 边标识, nonce)` 等于公开输入 | 1167-1182 |
| C-RA-14 | 资源边映射 | 叶节点由分配状态承诺、边标识、资源承诺与映射版本构成，经固定深度 8 的 Merkle 路径与方向位重算根 | 1209-1239 |
| C-RA-15 | 资源根承诺 | `Poseidon(域, 模式, 资源边根, 分配状态承诺, 映射版本, 映射纪元, 账本状态版本, 发布者承诺)` 等于公开输入 | 1241-1255 |

电路外、由宿主或系统层承担的检查：

| 检查 | 承担者 | 证据 | 标签 |
| --- | --- | --- | --- |
| 公开输入中的根任务承诺必须等于验证方预置值 | 宿主侧固定配置 | `src/host.rs:27-36` | `VERIFIED` |
| 策略版本必须等于配置值（电路只强制为 1） | 宿主侧固定配置 | `src/host.rs:57-63` | `VERIFIED` |
| 资源根承诺必须等于可信来源 | 宿主侧比较 + 可信根锚定 | `src/host.rs:108-117`、第 5 节 | `VERIFIED` |
| 父任务分配的外部签名 | 宿主侧构造规范消息，交外部验签器 | `src/host.rs:191-205`；注释 `:3-6` 声明本模块不验签 | `VERIFIED`（构造）／`NOT_CLAIMED`（验签不在此模块） |

### 2.3 资源状态证明

关系定义在 `experiments/p2_5_1_b3_groth16_spike/src/circuit.rs` 的 `O2RequestBoundMembershipCircuit`。三个逻辑公共输入在 `:1799-1808` 按冻结顺序声明。`VERIFIED`。

电路内约束（`VERIFIED`）：

| 编号 | 约束族 | 内容 | 行号 |
| --- | --- | --- | --- |
| C-B3-1 | 分配状态承诺 | 由分配标识、账户状态承诺与边集承诺重算，并等于第一个公开输入 | 1887-1910 |
| C-B3-2 | 账户字段范围 | a、c、d、l、q、f、r、version、epoch 均按 u64 约束；状态取值限于激活、冻结、关闭 | 1831-1845 |
| C-B3-3 | 边语义 | 每条边的状态取值、关闭标志与关闭版本语义逐条约束 | 1876-1884、1921-1927 |
| C-B3-4 | 成员选择 | 私有目标边与固定槽位边集逐字段相等，选择子唯一命中一条真实边 | 1912-1946 |
| C-B3-5 | 请求绑定 | 由请求承诺、目标边标识与 nonce 重算资源边绑定承诺，并等于第三个公开输入 | 1948-1955 |

**一处必须更正的表述**：任务包把"私有 Merkle 成员见证与资源边映射的关系"列为资源状态证明的核查项，但本仓库中资源状态证明**不使用 Merkle 路径**，它使用的是固定槽位边集上的一热（one-hot）成员选择；Merkle 路径出现在委托链证明的资源边映射中（C-RA-14，深度 8）。在 `experiments/p2_5_1_b3_groth16_spike/` 内检索 `Merkle` 与 `merkle` 均无匹配。`VERIFIED`。第 4 章若把 Merkle 成员关系写成资源状态证明的构造，会与源码不符；正确说法是：资源状态证明在**固定槽位**上证明目标边属于被承诺的边集，委托链证明在**固定深度**上证明分配状态记录位于被承诺的资源边映射中。

另一点边界：资源状态证明约束的是**分配状态**，即资源处于何种分配状态与哪条边被请求。它不约束余额、不约束扣减、不产生外部副作用。`results/e2e/INTERFACE_MAP.md` 与第 3 章 3.2 节均已作此限定。`NOT_CLAIMED`。

### 2.4 输入输出关系

| 证明 | 私有输入的来源 | 对外输出（公开输入） | 下游消费者 |
| --- | --- | --- | --- |
| 授权证明 | 身份、属性、持有者、审批摘要、请求开合 | 审批标签、请求承诺、策略版本、操作摘要、一次性标识 | 验证方；请求承诺、策略版本、操作摘要同时用于组内比较 |
| 委托链证明 | 根开合、凭据链、委托边、任务与请求开合、资源边映射路径 | 17 项，含根授权、终端凭据、根任务、子任务、分配、任务、父主体、请求、策略版本、操作摘要、分配状态、边绑定、资源根，以及四项终端暴露 | 验证方；其中 7 项参与组内比较或锚点比较 |
| 资源状态证明 | 分配标识、账户状态、边集、目标边、绑定 nonce | 分配状态承诺、请求承诺、资源边绑定承诺 | 验证方；三项全部用于组内比较 |

## 3. 逻辑公共输入的完整字段映射

序号说明：`下标` 为 `as_vec()` 的 0 基下标，也是错误变体与调试信息中使用的编号；`逻辑序` 为源码注释使用的 1 基序号。第 4 章正文不需要给出下标，但在作者内部映射表中必须保留，以便复核。

### 3.1 授权证明（5 项）

`experiments/agent_iam_zkp_ac1/src/ac1_public_inputs.rs:6-12` 定义名称数组，`:24-32` 定义顺序，`ac1_circuit.rs:83-87` 按同序分配公开输入。`VERIFIED`。

| 下标 | 逻辑序 | 字段 | 语义 | 论文表述 |
| --- | --- | --- | --- | --- |
| 0 | 1 | `approval_tag` | 审批标签，折叠审批摘要与随机量 | 审批标签 |
| 1 | 2 | `request_commit` | 请求引用与随机量的承诺 | 请求承诺 |
| 2 | 3 | `policy_version` | 策略版本，电路固定为 1 | 策略版本 |
| 3 | 4 | `op_digest` | 操作、目标、请求承诺与锚点标签的摘要 | 操作摘要 |
| 4 | 5 | `nullifier` | nonce 与持有者秘密的确定性导出 | 一次性标识 |

### 3.2 委托链证明（17 项）

结构体定义在 `native.rs:311-333`，顺序由 `:336-355` 的 `as_vec()` 固定，电路按同序在 `circuit.rs:623-647` 与 `:1088-1094` 分配。`VERIFIED`。

| 下标 | 逻辑序 | 字段 | 语义 | 参与组内比较 |
| --- | --- | --- | --- | --- |
| 0 | 1 | `root_authorization_commit` | 根授权锚点承诺 | 否 |
| 1 | 2 | `terminal_credential_commitment` | 终端凭据承诺 | 否 |
| 2 | 3 | `root_task_commit` | 根任务承诺 | 否（第 5 章用于跨组比较） |
| 3 | 4 | `subtask_commit` | 子任务承诺 | 否（第 5 章） |
| 4 | 5 | `assignment_commit` | 分配承诺 | 否（第 5 章） |
| 5 | 6 | `task_commit` | 任务承诺 | 否 |
| 6 | 7 | `parent_agent_commit` | 直接父主体承诺 | 否（第 5 章） |
| 7 | 8 | `o2_request_commit` | 请求承诺 | 是（与授权证明、资源状态证明） |
| 8 | 9 | `o2_policy_version` | 策略版本 | 是（与授权证明） |
| 9 | 10 | `o2_op_digest` | 操作摘要 | 是（与授权证明） |
| 10 | 11 | `allocation_state_commit` | 分配状态承诺 | 是（与资源状态证明） |
| 11 | 12 | `o2_edge_binding_commit` | 资源边绑定承诺 | 是（与资源状态证明） |
| 12 | 13 | `resource_edge_root_commit` | 资源边根承诺 | 否（参与可信锚点比较） |
| 13 | 14 | `terminal_arguments_commit` | 终端参数摘要 | 否 |
| 14 | 15 | `terminal_requested_cost` | 终端请求成本 | 否 |
| 15 | 16 | `terminal_exec_agent_commit` | 终端执行主体承诺 | 否（第 5 章：子主体与清单参与者逐项绑定） |
| 16 | 17 | `terminal_resource_commit` | 终端资源承诺 | 否 |

第 5 章从本表读取的字段恰为**五类**：下标 2 根任务承诺、下标 6 父主体承诺、下标 15 终端执行主体承诺、下标 3 子任务承诺、下标 4 分配承诺。依据是组合层对每个证明组读取并校验的字段清单，见 `src/online_budget/collaboration_composition.py:767-773`，本轮已直接核对。其余字段不进入该组检查；下标 13、14、16 尤其不得为凑足数量而列入交接清单。

### 3.3 资源状态证明（3 项）

结构体定义在 `experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:63-67`，顺序由 `:69-76` 固定；电路侧声明见 `p2_5_1_b3_groth16_spike/src/circuit.rs:1799-1808`。`VERIFIED`。

| 下标 | 逻辑序 | 字段 | 语义 |
| --- | --- | --- | --- |
| 0 | 1 | `expected_allocation_state_commit` | 分配状态承诺 |
| 1 | 2 | `expected_o2_request_commit` | 请求承诺 |
| 2 | 3 | `expected_o2_edge_binding_commit` | 资源边绑定承诺 |

### 3.4 顺序稳定性的测试证据

顺序不是约定，而是被测试固定的接口性质。以下测试文件存在且逐项断言顺序或数量，本轮未执行：`REPORTED`。

| 测试 | 断言对象 | 文件 |
| --- | --- | --- |
| `ac1_public_input_interface_is_fixed` | 授权证明五字段名称与顺序 | `experiments/agent_iam_zkp_ac1/tests/ac1_relation.rs` |
| `task_public_input_order_is_stable` | 委托链证明公开输入顺序 | `experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/auth_scope_chain.rs:428` |
| `native_and_gadget_public_inputs_agree` | 原生侧与电路侧公开输入一致 | 同文件 `:416` |
| `public_input_counts_and_shared_anchor_order_are_frozen` | 三份证明的公开输入数量与共享锚点顺序 | `experiments/p2_5_1_b3_cross_proof_verifier/tests/r_auth_b318_dual_proof.rs:424` |
| `typed_public_inputs_follow_frozen_orders` | 类型化公开输入的下标映射 | `experiments/p2_5_1_b3_cross_proof_verifier/tests/dual_proof_verifier.rs:150` |
| `constraint_counts_cover_three_shapes_and_public_input_count` | 资源状态证明三种形状的约束数与公开输入数 | `experiments/p2_5_1_b3_groth16_spike/tests/o2_request_bound_membership.rs` |

## 4. 组内绑定的七项检查

### 4.1 六项跨证明公共输入相等性检查

`experiments/p2_5_1_b3_cross_proof_verifier/src/lib.rs:444-462`，顺序固定，逐项短路返回。`VERIFIED`。

| 序号 | 左侧 | 右侧 | 失败变体 | 分组 |
| --- | --- | --- | --- | --- |
| 1 | 授权证明下标 1 请求承诺 | 委托链证明下标 7 请求承诺 | `O2RequestCommitMismatch` | 授权证明与委托链证明 |
| 2 | 授权证明下标 2 策略版本 | 委托链证明下标 8 策略版本 | `O2PolicyVersionMismatch` | 同上 |
| 3 | 授权证明下标 3 操作摘要 | 委托链证明下标 9 操作摘要 | `O2OpDigestMismatch` | 同上 |
| 4 | 委托链证明下标 10 分配状态承诺 | 资源状态证明下标 0 | `AllocationStateCommitMismatch` | 委托链证明与资源状态证明 |
| 5 | 委托链证明下标 7 请求承诺 | 资源状态证明下标 1 | `RAuthB318RequestCommitMismatch` | 同上 |
| 6 | 委托链证明下标 11 资源边绑定承诺 | 资源状态证明下标 2 | `EdgeBindingCommitMismatch` | 同上 |

### 4.2 第七项是锚点比较，不是相等性检查

第七项由 `:464-472` 完成，调用 `experiments/p2_5_1_b3_3_1_auth_scope_chain/src/host.rs:108-117` 的 `check_resource_edge_root_commit`：把委托链证明下标 12 的资源边根承诺与**验证方已获得的可信根承诺**比较，失败返回 `UntrustedResourceEdgeRootCommitment`。

它与前六项的区别有三点，第 4 章必须写清：

1. 比较对象不是另一份证明的公开输入，而是外部可信来源给出的值。
2. 该值的可信性不由本次比较建立；比较只判断"相等与否"。可信性由第 5 节的锚定流程建立，且发生在比较之前。
3. 前六项的比较失败意味着"两份证明描述的不是同一个请求或同一个资源状态"；第七项失败意味着"证明描述的根与当前受信根不是同一个"。

因此：

- 禁止表述为"六项两两相等"或"七项公共输入相等"。
- 正确表述有两种，任选其一："六项跨证明公共输入相等性检查，外加一项与可信资源根锚点的比较"；或"三份证明之间执行六项相等性检查，并与可信锚点执行一项比较"。
- 数量上必须写"六加一"，不能写"七项相等性检查"。

### 4.3 执行顺序与密钥独立性

`O2RAuthB318ThreeProofVerifier::verify_three_proof`（`:398-473`）的执行顺序：

| 步骤 | 动作 | 失败即返回 | 证据 |
| --- | --- | --- | --- |
| 1 | 校验三份公开输入向量的长度 | 断言（调试构建） | `:413-415` |
| 2 | 在授权证明自身验证密钥下验证 | `InvalidO2Proof` | `:417-422` |
| 3 | 在委托链证明自身验证密钥下验证 | `InvalidRAuthProof` | `:424-432` |
| 4 | 在资源状态证明自身验证密钥下验证 | `InvalidB318Proof` | `:434-442` |
| 5 | 三项授权证明与委托链证明的相等性 | `:444-452` | `REPORTED`（测试覆盖） |
| 6 | 三项委托链证明与资源状态证明的相等性 | `:454-462` | 同上 |
| 7 | 可信资源根承诺比较 | `UntrustedResourceEdgeRootCommitment` | `:464-472` |

密钥独立性有三层证据：构造函数分别接收三个验证密钥并在构造时预处理（`:379-389`）；证明包结构 `ThreeProofBundle`（`:357-366`）只含证明与公开输入，**不含验证密钥字段**，注释 `:353-356` 明确"从不携带验证密钥"；测试 `swapped_verifying_keys_are_rejected`、`swapped_o2_verifying_key_is_rejected`（`tests/r_auth_b318_dual_proof.rs:544`、`:812`）与 `same_shape_vk_binding` 的两个同形状换键用例（`experiments/p2_5_1_b3_host_boundary/tests/same_shape_vk_binding.rs`）核对换键必被拒绝。前两项 `VERIFIED`，测试结果 `REPORTED`。

### 4.4 为什么这不是聚合验证

聚合证明会把多份证明压成一个证明并以一次验证判定；递归证明会在电路内部验证另一份证明。本实现两者皆无：三份证明分别验证，验证结果按顺序短路，任何一份失败即返回，后续比较不执行。这一结构决定了论文可以主张"组内一致性由公共字段比较建立"，但不能主张"存在一个覆盖三份关系的单一证明"。

## 5. 可信资源根锚定机制

### 5.1 三层分离

| 层 | 做什么 | 不做什么 | 证据 |
| --- | --- | --- | --- |
| 电路层 | 重算并输出资源边根承诺（C-RA-14、C-RA-15） | 不知道哪个根是当前权威的 | `circuit.rs:1209-1255`；`host.rs:106-107` 注释 |
| 宿主层 | 比较公开输入与可信值；构造规范签名消息；规范化边集 | 不验签、不判新鲜度 | `host.rs:108-117`；`p2_5_1_b3_host_boundary/src/lib.rs:55-121` |
| 锚定层 | 验证记录来源、标识绑定、签名、根承诺重算、新鲜度、持久化提交 | 不作授权判断 | `p2_5_1_c1_resource_edge_root_trust/src/verifier_adapter.rs:130-171` |

### 5.2 记录与规范编码

`src/record.rs:201-253` 的唯一构造入口逐项检查：域与模式常量、字段元素的 32 字节小端规范编码、三个版本字段的规范十进制 u64（拒绝溢出与非规范写法）、声明的根承诺等于按冻结关系重算的值、签名恰为 64 字节且可解析。`VERIFIED`。签名消息由宿主侧既有函数生成（`host.rs:160-185`），锚定层不复制字节布局（`record.rs:123-125`、`README.md:16`）。

### 5.3 根标识与资源作用域的身份绑定

记录签名消息不覆盖根标识，因此根标识只能当查询键，不能当稳定资源身份。`src/identity.rs` 引入独立的发布者签名绑定对象，其规范消息逐字段带长度前缀并覆盖域、模式、根标识、资源作用域标识、密钥标识与发布者承诺（`README.md:20-38`）。`VERIFIED`（结构与常量）；`REPORTED`（其拒绝用例）。该文件同时给出三个不同强度的入口：`from_input`（仅编码校验）、`verify_signature`（密钥认证）、`check_consistency_with_record`（与记录绑定），`README` 第 44-49 行说明不提供未检查的公开构造。

作用域标识本身是**治理决定**而非密码学结论：密码学不能判定两个作用域字符串指向同一现实资源（`README.md:38`）。第 4 章须保留这一限定。

### 5.4 发布者登记与密钥有效期

`src/publisher_registry.rs`：`new` 只接受服务端选定的密钥记录，`unavailable` 使故障路径闭合（`:158-163`），`lookup` 依次检查密钥标识、状态、有效期窗口并返回记录（`:165` 起）。有效期是半开区间，`valid_from` 不小于 `valid_until` 在构造期即被拒绝（`README.md:55`）。信任来源是配置，不是记录自带公钥：`README.md:53` 说明记录无公钥字段。`VERIFIED`（结构）／`REPORTED`（拒绝用例）。

### 5.5 新鲜度与抗回滚

`src/freshness.rs:65-95` 的判定：任一受保护版本下降即拒绝（`StaleMapEpoch`、`MappingVersionRollback`、`LedgerStateVersionRollback`）；版本相同而内容指纹不同即冲突（`SameVersionContentConflict`）；版本相同且内容相同为幂等；其余为更新。`VERIFIED`。

持久化在 `src/anchor_store.rs`。建表语句 `SCHEMA_SQL`（`:88-111`）定义四张持久化表：`resource_root_identity` 保存根标识与资源作用域的身份绑定，`resource_scope_anchor` 保存按作用域键控的新鲜度锚，`trust_clock_high_water_mark` 保存时钟高水位，`runtime_config_binding` 保存数据库与配置清单指纹及配置代际的绑定。其中身份映射与作用域锚的更新由 `commit_identity`（`:271` 起）在同一个 `BEGIN IMMEDIATE` 事务内完成，依次为锚读取、判定、带条件的更新或插入、提交。`README.md:65-69` 只列三张表、未包含配置绑定表，表清单以 `SCHEMA_SQL` 为准。`VERIFIED`（结构）／`REPORTED`（并发与重启用例，见第 6 节）。

被判定的受保护字段有三项：**资源边映射的映射版本、映射纪元与账本状态版本**。三者属于资源边映射记录自身的新鲜度字段，是本节的机制对象，也是 4.6 节应当介绍的内容。它们与第 5 章根任务映射记录的记录版本与纪元是不同的对象，不能合并叙述，也不能因为第 10.2 节的概念隔离而删除。

时钟高水位与身份映射、作用域锚位于同一数据库，但高水位更新发生在验证流程的早期（`:135-136`），与身份映射、作用域锚的提交（`:162-164`）不是同一个事务。因此本节不主张"时钟观察与锚提交具备原子性"，只主张"身份映射与作用域锚的更新不半提交"。

### 5.6 可信记录的产出条件与顺序

`TrustAdapter::verify_root_record`（`:130-171`）的先后次序不可交换：

1. 读取服务时钟并写入高水位（`:135-136`）。
2. 重新检查记录的域与模式（`:144`）。
3. 从登记表按键标识取出密钥，并比对发布者承诺（`:146-149`）。
4. 验证身份绑定签名（`:151`）。
5. 验证身份绑定与记录一致（`:152`）。
6. 验证记录签名（`:154-155`）。
7. 重算根承诺并与声明值比对（`:157-160`）。
8. 持久化提交身份映射与作用域锚（`:162-164`）。
9. 构造只在成功路径上出现的可信记录对象（`:166-170`）。

后续检查失败时，身份映射与作用域锚的提交尚未发生，因此二者保持不变；但步骤 1 的时钟高水位更新可能已经在独立事务中提交。`README.md:49` 关于失败路径的测试结论应按这一事务边界理解：它说明的是身份映射与作用域锚未被写入，不是整个验证流程没有发生任何持久化写入。`VERIFIED`（顺序与事务边界）／`REPORTED`（失败路径用例）。

### 5.7 三证明验证如何取得可信根

`ThreeProofRootAdapter::verify_three_proof_with_root_id`（`:228-252`）只接受服务端的根标识：先查记录与身份绑定，再跑锚定流程，取出可信记录中的根承诺，用它填装新的证明包，最后调用冻结的三证明验证器。`ThreeProofBundle` 中的 `trusted_resource_edge_root_commit` 因此**不是**调用方可传参数。`README.md:89-91` 明确说明适配器从不接受调用方提供的可信根承诺，也从不把委托链证明下标 12 当作信任来源。`VERIFIED`。

### 5.8 未实现清单

以下不属于第 4 章可主张的内容（`README.md:101-109`，`VERIFIED` 为文档声明）：

- 登记治理与分布式公钥基础设施；
- 分布式可信时间；
- 分配账本的比较并交换；
- 执行器与日志集成；
- 跨服务原子性；
- 形式化密码学可靠性；
- 超出已配置发布者信任根的资源映射真实性；
- 主机时钟与本地数据库自身的防篡改。

## 6. 测试证据矩阵

### 6.1 用例分布

以下数量为本轮按 `#[test]` 计数所得，`VERIFIED`（文件与用例存在）；用例是否通过本轮未执行，故结论列为 `REPORTED`。

| 目录 | 文件与用例数 | 合计 |
| --- | --- | --- |
| `experiments/agent_iam_zkp_ac1/tests/` | `ac1_relation.rs` 4；`ac1_cross_key.rs` 1 | 5 |
| `experiments/p2_5_1_b3_3_1_auth_scope_chain/tests/` | `auth_scope_chain.rs` 133；`root_authorization_anchor_binding.rs` 2；`runtime_commitment_vectors.rs` 5 | 140 |
| `experiments/p2_5_1_b3_cross_proof_verifier/tests/` | `dual_proof_verifier.rs` 10；`r_auth_b318_dual_proof.rs` 24 | 34 |
| `experiments/p2_5_1_b3_host_boundary/tests/` | `canonical_edge_normalization.rs` 11；`same_shape_vk_binding.rs` 2 | 13 |
| `experiments/p2_5_1_c1_resource_edge_root_trust/tests/` | `trust_adapter_negative.rs` 18；`root_identity_binding.rs` 16；`anchor_store_multiprocess.rs` 11；`trust_adapter_persistence.rs` 4；`trusted_clock.rs` 3；`trust_adapter_positive.rs` 1 | 53 |
| `experiments/p2_5_1_b3_groth16_spike/tests/` | `o2_request_bound_membership.rs` 19；`request_bound_membership.rs` 19；`allocation_state_composition.rs` 17；`allocation_membership_composition.rs` 16；`edge_set_membership.rs` 15；`edge_membership.rs` 13；`integer_witness_gadgets.rs` 9；`range_constraints.rs` 8；`poseidon_conformance.rs` 7；`account_state_commitment.rs` 6 | 129 |
| `experiments/p2_5_1_b3_e2e_composition/tests/` | `end_to_end_dual_proof.rs` 5 | 5 |

合计 379 个用例。数量本身不是证据强度，第 4 章不引用该合计；它的用途是确认"每一类约束都有对应负例"。

### 6.2 按类别归纳：每类实际证明了什么

| 测试类别 | 代表用例 | 实际证明的性质 | 标签 |
| --- | --- | --- | --- |
| 正向：真实证明生成与验证 | `ac1_valid_witness_satisfies_relation_and_verifies`；`positive_chain_is_satisfied_for_every_allowed_depth`；`o2_valid_witness_request_commit_is_used_as_public_input`；`three_valid_proofs_with_all_shared_anchors_are_accepted`；`verified_root_commitment_is_passed_to_three_proof_verifier` | 在该固定形状下，三份证明可被真实生成并通过各自验证；组内六项与锚点比较全部成立时接受 | `REPORTED` |
| 电路负例（授权证明） | `ac1_negative_matrix_is_rejected`；`ac1_valid_proof_is_rejected_under_tampered_verifier_public_inputs` | 公开输入被替换后证明不再验证；策略、授权等级、操作与目标越界被拒 | `REPORTED` |
| 电路负例（委托链证明） | `neg_root_opening_field_changed_with_old_public_commit`、`neg_child_adds_unauthorized_operation`、`neg_child_adds_unauthorized_target`、`neg_child_adds_unauthorized_resource`、`neg_child_adds_unauthorized_role`、`neg_duplicate_active_resource_id`、`neg_task_requested_cost_exceeds_terminal_cap`、`neg_task_operation_not_in_terminal_scope`、`neg_inactive_padding_has_nonzero_field`、`neg_active_flags_are_not_contiguous`、`neg_child_credential_parent_link_depth1`、`neg_delegation_edge_parent_link_with_credential_link_correct` | 根开合、链连续性（两条独立父链接）、四维作用域非扩张、委托状态转换、终端成员关系、成本上界、填充与时序不变量各自可被单点违反并被拒 | `REPORTED` |
| 电路负例（资源状态证明） | `wrong_allocation_commitment_is_rejected`、`wrong_request_commit_public_input_is_rejected`、`wrong_o2_edge_binding_commitment_is_rejected`、`nonce_tampering_is_rejected_as_request_binding_failure`、`target_edge_id_tamper_with_recomputed_binding_fails_membership`、`selector_selecting_another_edge_fails_membership_with_original_request`、`index_mismatch_and_u64_overflow_are_rejected`、`empty_edge_set_has_no_admissible_member` | 三个公开输入各自不可替换；目标边必须命中真实边；一热选择子不能被移位；空边集无可接受成员 | `REPORTED` |
| 跨证明负例 | `valid_proofs_but_allocation_state_mismatch_is_rejected`、`valid_proofs_but_request_commit_mismatch_is_rejected`、`valid_proofs_but_edge_binding_mismatch_is_rejected`、`valid_o2_proof_but_request_mismatch_is_rejected`、`valid_o2_proof_but_op_digest_mismatch_is_rejected`、`wrong_o2_policy_version_is_rejected`、`valid_proofs_but_untrusted_resource_root_is_rejected` | 三份证明各自有效但公共字段不一致时必被拒；六项与第七项各自可单独触发拒绝 | `REPORTED` |
| 密钥与密钥槽位 | `swapped_verifying_keys_are_rejected`、`swapped_o2_verifying_key_is_rejected`、`alternate_o2_vk_with_same_relation_shape_is_rejected`、`alternate_b318_vk_with_same_relation_shape_is_rejected`、`old_and_new_verifying_keys_cross_reject` | 换用同形状的其他验证密钥必被拒；验证密钥不由证明包提供 | `REPORTED` |
| 锚点负例 | `wrong_signature_is_rejected`、`modifying_signed_field_is_rejected`、`unknown_publisher_is_rejected`、`revoked_key_is_rejected`、`not_yet_valid_key_is_rejected`、`expired_key_is_rejected`、`wrong_domain_is_rejected_before_verification`、`wrong_schema_is_rejected_before_verification`、`non_canonical_fr_encoding_is_rejected`、`u64_overflow_and_noncanonical_decimal_are_rejected`、`record_supplied_public_key_cannot_establish_trust` | 记录自带的公钥不能建立信任；签名、域、模式、编码、密钥状态与有效期各自构成独立拒绝点 | `REPORTED` |
| 标识绑定负例 | `root_id_mutation_without_resignature_is_rejected`、`resource_scope_id_mutation_without_resignature_is_rejected`、`same_root_id_cannot_rebind_to_another_scope`、`old_record_with_new_root_id_cannot_bypass_rollback`、`record_and_binding_root_id_mismatch_is_rejected`、`identity_and_anchor_update_are_atomic_on_failure` | 根标识不能改绑到另一作用域；换根标识不能绕过回滚检查；身份映射与锚更新不半提交 | `REPORTED` |
| 新鲜度与回滚 | `stale_map_epoch_is_rejected_after_reopen`、`mapping_version_rollback_is_rejected`、`ledger_state_version_rollback_is_rejected`、`same_version_different_content_is_rejected`、`restart_preserves_anchor_and_rejects_old_version` | 重启后状态保持；任一路径的版本下降被拒；同版本异内容被拒 | `REPORTED` |
| 持久化并发 | `mp_test1_legal_increasing_versions_order_independent`、`mp_test2_old_version_rollback_rejected`、`mp_test3_different_scopes_independent`、`mp_test4_same_root_id_conflicting_binding`、`mp_test5_busy_locked_is_clear_store_error`、`mp_test6_forced_termination_rolls_back`、`mp_test7_identical_concurrent_requests_are_idempotent`、`mp_test8_different_config_versions_isolated`、`mp_test9_same_version_different_content_conflict`、`concurrent_same_version_updates_do_not_both_succeed` | 多进程条件下合法递增可收敛、非法下降被拒、不同作用域互不影响、冲突不半提交、锁竞争有明确错误、进程强杀后回滚 | `REPORTED` |
| 时钟 | `not_yet_valid_key_is_rejected_by_service_clock`、`expired_key_is_rejected_by_service_clock`、`legacy_root_id_anchor_rows_fail_closed` | 密钥有效期按服务时钟判定；旧版锚表使流程闭合失败 | `REPORTED` |
| 宿主规范化负例 | `duplicate_raw_edge_id_is_rejected`、`status_zero_and_seven_are_rejected`、`closed_reclaimed_requires_closed_present`、`non_closed_edge_with_closed_fields_is_rejected`、`zero_closed_present_with_nonzero_closed_version_is_rejected`、`different_permutations_share_canonical_set_and_commit` | 重复原始标识、非法状态、关闭语义不一致被拒；排列不影响规范结果与承诺 | `REPORTED` |
| 规范化与证明输入同源 | `canonical_edges_drive_prepared_public_inputs`、`host_normalization_fail_closed_precedes_proof_preparation`、`preparation_rejects_invalid_shapes_counts_and_index_without_panicking` | 承诺输入、证明输入与逻辑公开输入来自同一份规范化数据；规范化失败先于证明准备 | `REPORTED` |
| 承诺向量冻结 | `agent_commit_matches_frozen_vectors`、`resource_commit_matches_frozen_vectors`、`commitment_domains_are_frozen_and_separated`、`tv1_produces_frozen_edge_set_commitment`、`poseidon_conformance` 系列 | 域分离与承诺取值被冻结向量固定 | `REPORTED` |

### 6.3 未覆盖项

以下项目在第 4 章的测试证据中**没有**对应用例，写作时不得暗示已覆盖（`NOT_VERIFIED`）：

1. 撤销的即时生效与撤销检查。
2. 一次性标识的唯一性消费与重放防护（跨服务或全局）。
3. 三份证明的聚合或递归构造（仓库中不存在，不是缺口而是范围）。
4. 电路与预期关系的形式化等价。
5. 恶意验证密钥（部署期替换）的可检测性。
6. 资源状态证明与外部账本扣减的一致性。

## 7. 证据标签分类

| 条目 | 标签 | 依据 |
| --- | --- | --- |
| 授权证明 5 项公开输入及其顺序 | `VERIFIED` | `ac1_public_inputs.rs:6-12`、`ac1_circuit.rs:83-87` |
| 授权证明的电路内约束族 C-A1-1 至 C-A1-11 | `VERIFIED` | `ac1_circuit.rs` 对应行 |
| 授权证明不覆盖签发方签名、撤销、执行证据 | `VERIFIED` | `ac1_circuit.rs:16-17` |
| 锚点签发方验证审批与凭据后签名锚点 | `VERIFIED` | `ac1_anchor.rs:127-192` |
| 验证方校验锚点签名、签发者、有效期与公开输入一致 | `VERIFIED` | `ac1_anchor.rs:194-235` |
| 撤销检查 | `NOT_VERIFIED` | 集成目录内检索无匹配；电路注释列为电路外 |
| 委托链证明 17 项公开输入及其顺序 | `VERIFIED` | `native.rs:311-333`、`:336-355` |
| 委托链证明的约束族 C-RA-1 至 C-RA-15 | `VERIFIED` | `circuit.rs` 对应行 |
| 四维作用域非扩张 | `VERIFIED` | `circuit.rs:212-264` |
| 委托状态转换（深度、有效期、成本上限、策略版本） | `VERIFIED` | `circuit.rs:541-614` |
| 资源状态证明 3 项公开输入及其顺序 | `VERIFIED` | `cross_proof_verifier/src/lib.rs:63-76`、`groth16_spike/src/circuit.rs:1799-1808` |
| 资源状态证明使用固定槽位成员选择而非 Merkle 路径 | `VERIFIED` | `groth16_spike/src/circuit.rs:1912-1946`；全目录检索 `Merkle` 无匹配 |
| 资源边映射使用固定深度 8 的 Merkle 路径 | `VERIFIED` | `auth_scope_chain/src/native.rs:51`、`circuit.rs:1200-1239` |
| 六项跨证明相等性检查及其失败变体 | `VERIFIED` | `cross_proof_verifier/src/lib.rs:444-462` |
| 第七项为可信锚点比较而非相等性检查 | `VERIFIED` | `:464-472`、`host.rs:108-117` |
| 三份证明分别验证、不聚合、不递归 | `VERIFIED` | `:1-7`、`:417-442` |
| 三份证明各用独立验证密钥，证明包不含密钥 | `VERIFIED` | `:122-133`、`:353-389` |
| 换键必被拒绝 | `REPORTED` | 换键用例存在，本轮未执行 |
| 可信根记录规范编码与唯一构造 | `VERIFIED` | `record.rs:201-253` |
| 根标识与作用域的身份绑定由独立签名承担 | `VERIFIED` | `identity.rs:20-22`、`:122-211`、`README.md:20-38` |
| 发布者登记为信任来源，记录自带公钥无效 | `VERIFIED` | `publisher_registry.rs:129-176`、`README.md:53` |
| 新鲜度判定规则（下降拒绝、同版本异内容冲突） | `VERIFIED` | `freshness.rs:65-95` |
| 单事务提交身份映射与作用域锚 | `VERIFIED` | `anchor_store.rs:271` 起、`README.md:65-73` |
| 重启、并发、强杀回滚行为 | `REPORTED` | 多进程与持久化用例存在，本轮未执行 |
| 可信记录只在全部检查通过后产生 | `VERIFIED` | `verifier_adapter.rs:130-171` |
| 三证明适配器只接受根标识、不接受调用方给的根承诺 | `VERIFIED` | `verifier_adapter.rs:228-252`、`README.md:89-91` |
| 资源分配状态不等于实际消耗或扣减 | `NOT_CLAIMED` | 第 3 章 3.2 节、`INTERFACE_MAP.md:71` |
| 跨服务原子性、分配账本的比较并交换、跨域事务 | `DESIGNED`（未实现） | `README.md:101-109` |
| 形式化可靠性、匿名性、电路等价性 | `NOT_CLAIMED` | 第 3 章 3.3、3.6 节 |
| 单主体证明组绑定不等于跨主体协作验证 | `NOT_CLAIMED` | 第 3 章 3.2 节第一组条件；本文件第 10 节 |

## 8. 第 4 章建议结构与图示方案

### 8.1 结构评估结论

任务包给出的 4.1 至 4.7 结构与 P6-F-3 的章节边界一致，可以照此写作，不需要调整顺序。三点微调建议：

1. 4.1 不写"为什么采用三个独立证明"的动机叙事，改为写**分工**：三份证明各自约束的对象不同，且三者互不替代。动机在第 3 章已由威胁模型给出。
2. 4.5 的标题建议明确"组内"，例如"单主体证明组的组内绑定"。原标题"单主体证明组的跨证明绑定"中"跨证明"容易被读成"跨主体"。
3. 4.6 的标题建议加"仅锚定"，例如"可信资源根锚定机制及其边界"，使读者在标题层就看到该机制不承担授权判断。

| 小节 | 内容 | 核心问题 | 必须依据 | 与前后章关系 |
| --- | --- | --- | --- | --- |
| 4.1 | 授权证明架构概述 | 三份证明分别约束什么，为什么不能互相替代 | 第 2.0 节、第 2.4 节 | 承接第 3 章 3.2 节的证明组定义 |
| 4.2 | 基于授权证明的请求授权 | 如何约束请求的授权相关属性 | 第 2.1 节、第 3.1 节 | 为 4.5 提供请求承诺、策略版本、操作摘要三个比较字段 |
| 4.3 | 基于委托链证明的委托路径 | 如何约束委托路径与权限范围 | 第 2.2 节、第 3.2 节 | 为 4.5 提供五个比较字段与资源根承诺 |
| 4.4 | 基于资源状态证明的分配状态 | 如何约束分配状态与资源边绑定 | 第 2.3 节、第 3.3 节 | 为 4.5 提供三个比较字段 |
| 4.5 | 单主体证明组的组内绑定 | 如何确保三份证明描述同一请求与同一资源状态 | 第 4 节 | 本章的机制核心；第 5 章在此之上加主体间约束 |
| 4.6 | 可信资源根锚定机制及其边界 | 如何把证明中的根承诺与可信来源连接 | 第 5 节 | 说明第七项检查的可信性从何而来 |
| 4.7 | 本章小结 | 本章建立了什么，留下什么边界 | 第 7 节 | 明确把清单、映射权威、跨组关系交给第 5 章 |

### 8.2 篇幅与写法

第 3 章正文约 6 400 汉字、四张表。第 4 章建议控制在 7 000 至 8 500 汉字、三至四张表、两张图。约束族不要逐条罗列（本文档第 2 节列出 31 条族，正文不应等量复述），应按"作用域非扩张""委托状态转换""请求体开合""资源边映射"四组叙述，每组给出必要条件与一个反例类型，其余放进作者内部映射表。

### 8.3 图 4 方案：三类证明的结构与输入输出

| 元素 | 内容 | 证据 |
| --- | --- | --- |
| 三个方框 | 授权证明、委托链证明、资源状态证明，并列，不嵌套 | 第 2.0 节 |
| 每个方框上部 | 私有输入族（不列字段名，只标"身份与属性开合""凭据链与作用域开合""账户状态与边集开合"） | 第 2.1 至 2.3 节 |
| 每个方框下部 | 公开输入数量（5、17、3），不逐字段列出 | 第 3 节 |
| 方框之间的六条连线 | 每条标注被比较的字段名与所属证明 | 第 4.1 节 |
| 右侧独立节点 | 可信资源锚点，用一条单向箭头指向委托链证明的资源边根承诺，箭头标"比较，非等式" | 第 5.1 节 |
| 底部 | 一个"组内一致性判定"入口，三条证明各自验证的箭头汇入 | 第 4.3 节 |

图中禁止出现：聚合证明节点、递归验证节点、第二个子智能体、协作清单、根任务映射权威、派发判定。这些属于第 5 章。

### 8.4 图 5 方案：单主体验证与锚定流程

建议用泳道图，四条泳道：证明生成方、验证方、发布者登记与锚存储、可信根记录来源。步骤按第 4.3 节与第 5.6 节的顺序编号，共约九步：

1. 锚定层读取服务时钟并写高水位。
2. 按根标识取出记录与身份绑定。
3. 按密钥标识取出发布者密钥并比对承诺。
4. 验证身份绑定签名与绑定一致性。
5. 验证记录签名并重算根承诺。
6. 提交身份映射与作用域锚（单事务）。
7. 产出可信根承诺。
8. 三次独立验证（各自密钥）。
9. 六项相等性检查与一项锚点比较。

失败分支只需画两条：第 4 至 6 步任一失败即不产出可信根；第 8 步任一失败即不进入第 9 步。图中不得出现"验证通过即允许执行"的箭头，因为派发门在第 5 章且当前对所有结果拒绝。

### 8.5 图号问题（需作者决定）

当前全稿没有任何插图，表号已连续至表 6。任务包所称"图 4""图 5"在全稿中并无前序图号支撑。两种处理方式：

1. 按首次出现顺序编号为"图 1""图 2"，与现有表号策略一致（表号从第 2 章连续编排）。
2. 改为按章编号"图 4-1""图 4-2"，与表号策略不一致，但插入早期章节时不需要重编号。

建议采用方式一并在第 4 章首次出现处编号，待全文定稿时统一检查。本节沿用任务包中的称呼，正式成稿时按上述决定改写。

## 9. 每节可支持的主张与禁止使用的过强表述

### 9.1 逐节对照

| 小节 | 可支持的主张 | 禁止使用 |
| --- | --- | --- |
| 4.1 | 三份证明分别约束请求授权属性、委托路径与权限范围、资源分配状态；三者由不同关系定义、不同验证密钥与不同公开输入集合构成，互不替代 | "三份证明构成一个整体证明"；"组合证明"；"一次验证覆盖三类关系" |
| 4.2 | 授权证明约束请求的授权相关属性及其与请求承诺、策略版本、操作摘要之间的一致性，并把一次性标识纳入公开输入 | "授权证明证明该请求获得批准"；"授权证明完成身份认证"；"授权证明保证一次性标识不被重复使用"；"授权证明防止重放" |
| 4.3 | 委托链证明约束根授权到终端凭据的委托路径成立、四维权限范围不扩张、委托状态按规则转换，并把任务、分配与请求体绑定到同一请求 | "委托链证明证明权限授予在现实中合理"；"证明委托链无长度限制"；"证明支持任意深度委托" |
| 4.4 | 资源状态证明约束分配状态承诺、边集成员关系与资源边绑定承诺之间的一致性 | "资源状态证明证明资源已被实际消耗或扣减"；"证明余额充足"；"证明资源可用性" |
| 4.5 | 组内绑定由六项跨证明公共输入相等性检查加一项可信资源根承诺比较建立；三份证明分别验证，任一失败即拒绝 | "七项公共输入相等"；"六项两两相等"；"组内绑定即跨主体协作验证"；"组内一致即授权成立" |
| 4.6 | 可信根承诺来自发布者签名的记录，经密钥登记、标识绑定、签名、根承诺重算、新鲜度与持久化提交后产出；电路只重算承诺，不判定权威 | "证明中的根承诺本身可信"；"锚点承担授权判断"；"锚点存储不可回滚"；"可信时间源" |
| 4.7 | 本章建立了单主体内部的三证明一致性与根锚定；清单、映射权威、跨组关系与派发判定不在本章 | "本章给出完整的多主体授权验证"；"单主体验证可推广到任意规模协作" |

### 9.2 全章级禁用清单

除上表外，下列表述在全章禁用（与 `P6_F_4_0_CHINESE_JOURNAL_WRITING_SPEC.md` 第 3.2 节、第 5.3 节一致）：

1. 内部代号进入正文：阶段编号、关系代号、实验代号、提交标识、分支名、路径。
2. "首次提出""填补空白""完全解决""显著优于"。
3. 把测试中的拒绝次数写成"防御了若干类攻击"。
4. 把正向用例的接受写成"安全性得到证明"。
5. 把资源分配状态写成资源消费、扣减或结算。
6. 把主体标识绑定写成身份认证。
7. 把组内等式写成跨主体检查。

### 9.3 一处既有规范的内部冲突及处理

`P6_F_4_0_CHINESE_JOURNAL_WRITING_SPEC.md` 第 2.2 节把"资源状态证明"定义为"证明所消耗资源处于声明的分配状态"。该措辞与第 3 章 3.2 节修订后的表述冲突：第 3 章已明确"该状态描述的是资源处于何种分配状态，而不是资源已在外部系统中被实际消耗或扣减"。

处理方式：第 4 章以第 3 章的表述为准，不恢复"所消耗资源"。本阶段不修改写作规范文件；若需要统一，应在后续独立的规范修订中处理，届时把该条目改为"证明资源处于所声明的分配状态，以及该状态与请求承诺、资源边绑定的一致性"。

## 10. 与第 5 章的边界清单

### 10.1 归属划分

| 机制 | 归属 | 第 4 章允许写到什么程度 | 证据 |
| --- | --- | --- | --- |
| 组内六项相等性检查 | 第 4 章 | 完整展开 | 第 4.1 节 |
| 可信资源根承诺比较 | 第 4 章 | 完整展开，但只写"比较" | 第 4.2 节 |
| 根记录的来源、签名、新鲜度、持久化 | 第 4 章 | 展开到"可信承诺如何产出"，不展开部署治理 | 第 5 节 |
| 协作清单的解析、签名、有效期窗口 | 第 5 章 | 只写"清单是第 5 章的判定对象之一" | `collaboration_composition.py:311-362` |
| 清单参与者数量固定为二 | 第 5 章 | 不写 | 同文件 `:355` |
| 资源边映射的映射版本、映射纪元与账本状态版本 | 第 4 章 | 完整展开，作为可信根新鲜度判定的受保护字段 | `freshness.rs:65-95`、第 5.5 节 |
| 根任务映射权威的记录版本与纪元、撤销标志 | 第 5 章 | 只写"根任务承诺的可信来源不在本章" | `root_task_mapping_authority.py:324` 起的记录类 |
| 映射记录不含主体字段 | 第 5 章 | 不写（属第 3 章已给出的模型边界） | 同文件；第 3 章 3.3 节 |
| 跨组根任务与父主体相同、子主体互异、子任务与分配互异 | 第 5 章 | 不写 | 第 3 章 3.2 节第二组条件 |
| 执行绑定（操作标识与请求指纹比对） | 第 5 章 | 不写 | `P6_C_2_3` 的层叠顺序 |
| 派发门与无条件拒绝 | 第 5 章 | 不写 | `collaboration_composition.py:579-602` |
| 按固定顺序分层拒绝的整体流程 | 第 5 章 | 不写 | 第 3 章 3.4 节末段 |

### 10.2 第 4 章不得出现的第 5 章概念

以下概念在第 4 章正文、图 4 与图 5、图注中均不得出现：协作清单及其签名、根任务映射权威、根任务映射记录的版本与纪元、跨组互异性、子操作标识与请求指纹、执行绑定、派发判定、派发门、清单消费状态机、跨主体关系约束。

这里有两套容易混淆的版本与纪元，必须按对象区分，不能一并禁写：

| 概念 | 所属对象 | 归属 | 论文表述 |
| --- | --- | --- | --- |
| 映射版本、映射纪元、账本状态版本 | 资源边映射记录，用于可信根的新鲜度与抗回滚判定 | 第 4 章（5.5、4.6） | 资源边映射的版本、映射纪元与账本状态版本 |
| 记录版本与纪元 | 根任务引用与描述承诺的映射记录，用于识别单条记录的行替换 | 第 5 章 | 根任务映射记录的版本与纪元 |

第 4 章若因本节禁写清单而删掉资源边映射的三项版本字段，会把 4.6 节的可信根新鲜度机制写成空话；反过来，第 4 章也不得提前引入根任务映射记录的版本与纪元。区分依据是两者作用在不同对象上：前者保护资源边映射本身，后者保护根任务映射记录。

第 4 章可以出现一次"本章结论只覆盖单个证明组"的说明，但不得展开上述机制的内容。

### 10.3 交接接口

第 4 章结束时，应向第 5 章交出四个明确对象，且不越过它们：

1. **证明组**：三份分别验证的证明与其公开输入；
2. **组内判定**：六项相等性检查加一项锚点比较的判定结果，二值且互斥；
3. **可信根承诺**：由锚定流程产出的不可伪造对象，其值只能来自成功路径；
4. **字段级接口**：五类公开输入——根任务承诺（下标 2）、父主体承诺（下标 6）、终端执行主体承诺（下标 15）、子任务承诺（下标 3）、分配承诺（下标 4）。第 5 章据此构造主体间关系约束，字段清单依据 `src/online_budget/collaboration_composition.py:767-773`。第 4 章不解释这些字段在组合层如何被比较，只保证它们已被组内约束固定。

第 5 章不应重复第 4 章的电路细节，第 4 章也不应预告第 5 章的判定结果。

## 11. 本轮发现与待决事项

### 11.1 需要更正的三处表述

1. **资源状态证明的成员关系不是 Merkle。** 任务包把它写成"私有 Merkle 成员见证与资源边映射的关系"。源码中资源状态证明采用固定槽位一热成员选择，Merkle 路径在委托链证明的资源边映射中。第 4 章必须按此区分，否则会与 C-RA-14 和 C-B3-4 同时冲突。
2. **图号缺少前序支撑。** 全稿目前无图，表号已至表 6。第 4 章若插图，编号需按第 8.5 节的两种方式之一决定。
3. **写作规范第 2.2 节的"所消耗资源"与第 3 章修订后的表述冲突。** 第 4 章以第 3 章为准；规范文件的统一留待独立修订。

### 11.2 需要作者决定的两件事

1. 第 4 章是否引用第 3 章的表 6 安全目标编号（G1、G2）。若引用，需与第 3 章正文一致，且不得把 G3 至 G6 的内容提前写入本章。
2. 4.2 节是否介绍锚点签发方这一外部角色。它是授权证明语义完整性的必要背景（否则读者会误以为证明本身证明批准），但它属于部署侧，且其撤销检查未实现。建议只在 4.6 的位置以一段说明"签发事实由外部签名承担"，不在 4.2 展开。

### 11.3 结论

三类证明的公共输入字段与顺序、六项相等性检查与一项锚点比较、可信根的产出顺序、以及组内绑定与跨主体关系的分界，均已在源码层逐项核实。第 4 章可以据此写作，且不需要新增任何安全保证。本章的正当主张集中在一点：**三个独立验证的证明，通过六项字段相等性与一项外部锚点比较，构成一个内部一致、并连接到可信资源状态的授权证明组**；除此之外的结论都属于第 5 章或明确不属于系统保证。

### 11.4 R1 修订记录

R1 只修正两处精度问题，落实为四项改动，不改变任何已核实的字段映射、检查数量或章节边界：

| 修订 | 位置 | 内容 | 依据 |
| --- | --- | --- | --- |
| 交接字段数量 | 3.2 节表末段、10.3 节第 4 项 | 由"六项公开输入"改为"五类公开输入"，并逐项给出下标；明确下标 13、14、16 不进入该组检查 | `collaboration_composition.py:767-773` |
| 终端执行主体的归属 | 3.2 节表 | `terminal_exec_agent_commit` 的标注由"否"改为"第 5 章：子主体与清单参与者逐项绑定" | 同上 |
| 两套版本概念 | 5.5 节、10.1 节、10.2 节 | 区分资源边映射的映射版本、映射纪元、账本状态版本（第 4 章）与根任务映射记录的版本与纪元（第 5 章） | `freshness.rs:65-95`、第 3 章 3.3 节 |
| 事务边界 | 5.5 节 | 明确时钟高水位更新与身份映射、作用域锚提交是两个独立事务，本节不主张二者原子 | `anchor_store.rs:231-253`、`:285` 起 |

另有一处非阻塞的表述统一：8.1 节 4.3 行的"四个比较字段"更正为"五个比较字段"，与六项相等性检查中由委托链证明提供的字段数一致（下标 7 至 11）。

### 11.5 R2 修订记录

R2 只校准锚点存储结构与失败路径的事务表述，不改动 R1 已定稿的字段交接与版本归属：

| 修订 | 位置 | 内容 | 依据 |
| --- | --- | --- | --- |
| 表数量 | 5.5 节 | 由"三张表"改为四张表，补入保存配置清单指纹与配置代际的绑定表；注明身份映射与作用域锚的更新同事务，配置绑定表不在该事务内 | `anchor_store.rs:88-111`、`:271` 起、`:136-187` |
| 失败路径语义 | 5.6 节 | 改为"身份映射与作用域锚未提交"，并说明步骤 1 的时钟高水位可能已在独立事务中提交 | `verifier_adapter.rs:135-136`、`anchor_store.rs:231-253` |

`README.md:65-69` 的三张表清单早于配置绑定表，本文件以 `SCHEMA_SQL` 为表结构依据。
