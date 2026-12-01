# P2_5_1_B_1_STATE_COMMITMENT_CONTRACT

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.1 — State Commitment Encoding Contract |
| 基线提交 | `8dec1598ccbbad2220453d826c615a0994a199bc` |
| 基线分支 | `p2-5-1-a-1-1-6-combined-path-dual-anchor` |
| 新分支 | `p2-5-1-b-1-state-commit-contract` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-1-state-commit-contract` |
| 状态 | `READY_FOR_INDEPENDENT_REVIEW` |
| 范围 | 冻结 `state_commit` / `allocation_state_commit` 的编码契约与跨模块测试向量 |
| 提交 SHA | 见最终 Git 记录；本报告不内嵌自身提交 SHA，避免自引用 |

B.1 不是推翻 A 阶段，也不实现完整 Allocation Ledger。它只把 A 阶段遗留的第 1 项——状态承诺域分隔与字段顺序——冻结为状态服务、Groth16 电路和独立审计者共同遵循的技术契约。当前状态、CAS、并发原子性、事件持久化与新鲜度仍由状态服务负责；ZKP 只证明相对于某个状态承诺的关系。本阶段不修改 O2、PLONK、Halo2 或任何电路实现。

---

## 0. 结论摘要

- 复用 Groth16/Arkworks 主线的 BLS12-381 `Fr` 与现有 Poseidon 参数，不新起一套参数；
- `state_commit_i` 是账户级承诺，覆盖 `allocation_id`、父账户绑定、`A/C/D/L/Q/F/R`、`version`、`epoch`、`status`；
- `edge_set_commit_i` 绑定父账户的子 allocation edge 集合；
- `allocation_state_commit_i` 是授权/执行请求使用的派生承诺，绑定 `state_commit_i` 与 `edge_set_commit_i`；
- 三类承诺使用不同域分隔标签，互不兼容、不得互换；
- 整数、布尔、枚举、可选字段、ID、变长数组均有唯一编码；
- 给出 9 组跨模块测试向量和 native 参考输出；状态服务与未来电路 gadget 必须对 TV1 得到同一承诺；
- 本阶段只冻结编码契约，不声称已实现数据库字段、Groth16 gadget、范围约束或 ZK soundness。

---

## 1. 只读审计基线

### 1.1 Poseidon 与 Groth16 现状

事实来源：

| 主题 | 文件与行 | 事实 |
|---|---|---|
| Poseidon 参数 | `experiments/agent_iam_zkp/src/relation.rs:110-128` | BLS12-381 `Fr`，rate=2、capacity=1、8 full rounds、57 partial rounds、alpha=17、skip_matrices=0；ARK/MDS 由 Arkworks 0.5 `find_poseidon_ark_and_mds` 确定性生成 |
| native 哈希 | 同上 `:130-135` | 按序 absorb 全部输入，squeeze 1 个 `Fr` |
| 电路 gadget 模式 | `experiments/agent_iam_zkp_ac1_perf/src/opt_identity_direct.rs:89-98` | `PoseidonSpongeVar` 按序 absorb、一次 squeeze 1 个元素 |
| 域分隔元素 | `experiments/agent_iam_zkp_ac1/src/ac1_relation.rs:35-37` | `Scalar::from_le_bytes_mod_order(domain.as_bytes())` |
| 字符串到 Fr | 同上 `:43-49` | `Fr::from_le_bytes_mod_order(SHA256(domain \|\| 0x00 \|\| value_utf8))` |
| 跨系统参数纪律 | `experiments/cross_proof_system_spec/POSEIDON_PARAMETERS.md:31-69` | ARK/MDS 不得手写；输入顺序、squeeze 次数、rate/capacity/rounds/alpha 与 domain 位置不得改变 |
| 外部字段 JSON | `experiments/o2_agent_iam_integration/src/ac1_bridge.rs:102-104` | Fr 以十进制字符串表示 |
| D11.3 状态承诺 | `docs/D11.3_B_POSEIDON_PARAMETER_FREEZE.md:30-43,63-80` | Pallas `Fp` + `P128Pow5T3` + `ConstantLength<L>`；与本契约的 BLS12-381 `Fr` 不兼容 |

结论：B.1 采用 BLS12-381 `Fr` 的 Arkworks Poseidon 参数族；D11.3 的 Pallas `Fp` 状态承诺是另一个系统，不能复用测试向量，也不能视为同一承诺。

### 1.2 `state_commit` / `allocation_state_commit` 现状

全仓搜索显示，P2.5.1 的 `state_commit` / `allocation_state_commit` 当前只出现在研究文档与 SQL 伪代码中，没有可执行计算函数、没有 Fr/Fp 编码、没有域常量，也没有真实 Receipt/Journal 字段。它们是设计占位符，不是已实现承诺。

- A 阶段账户级定义在 `BUDGET_ALLOCATION_AND_CONCURRENCY.md:130-134`；
- 授权/执行请求用途见 `MINIMAL_AUTHORIZATION_RELATION.md:75-100,128-167`；
- 公开输入候选与责任边界见 `PROOF_RELATION_AND_SYSTEM_INTEGRATION.md:44-61,115,175`；
- 未解决项见 `BUDGET_ALLOCATION_AND_CONCURRENCY.md:1555-1563` 与 `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md:397-406`。

Receipt / Journal 现有链以 SHA256 canonical digest 和 Ed25519 签名做交叉绑定；`operation_id`、`binding_digest`、`execution_link_tag` 不是 Groth16 公开输入，也不是 Poseidon 承诺。B.1 不改变这些语义。

---

## 2. 承诺原语与通用编码规则

### 2.1 Poseidon 调用

```text
field        = ark_bls12_381::Fr
rate         = 2
capacity     = 1
full_rounds  = 8
partial_rounds = 57
alpha        = 17
skip_matrices = 0
ARK/MDS      = find_poseidon_ark_and_mds::<Fr>(Fr::MODULUS_BIT_SIZE, 2, 8, 57, 0)
call         = PoseidonSponge::absorb(all_inputs_in_order) -> squeeze_native_field_elements(1)[0]
```

电路中必须使用同一参数族、`PoseidonSpongeVar`、同一输入顺序、一次 squeeze 1 个元素。不得拆成多轮 absorb/squeeze，不得改变 domain 元素位置。

### 2.2 域分隔标签

| 常量 | 字符串 | 编码 |
|---|---|---|
| `DOMAIN_ID` | `P2_5_1_ID_V1` | SHA256-to-Fr 的内部域，不作为 Poseidon 输入直接吸收 |
| `DOMAIN_STATE_ACCOUNT` | `P2_5_1_STATE_ACCOUNT_V1` | `Fr::from_le_bytes_mod_order(ASCII bytes)`，第 1 个 Poseidon 输入 |
| `DOMAIN_EDGE_SET` | `P2_5_1_EDGE_SET_V1` | 同上 |
| `DOMAIN_ALLOCATION_STATE` | `P2_5_1_ALLOCATION_STATE_V1` | 同上 |

`schema_version = 1` 也作为独立 Poseidon 输入元素。

### 2.3 基础类型编码

| 类型 | 编码 | 电路要求 |
|---|---|---|
| `u64` | `Fr::from(v)`，等价于 8 字节 small-endian 整数注入 | 后续电路必须做 64 位范围约束；B.1 不实现约束 |
| bool | `0` / `1` | 必须布尔约束 |
| 枚举 | 固定映射表，见 §3.3 | 必须限定在合法取值集合 |
| 可选值 | `(present_tag, value_or_0)`；null=`(0,0)`；present=`(1,value)` | 两个元素都进入承诺，present `0` 与 null 不碰撞 |
| 字符串 ID | `hash_to_fr("P2_5_1_ID_V1", value)` | 电路只接收映射后的 Fr；SHA256 原像由链下服务校验 |
| 外部 JSON | Fr 与 u64 一律十进制字符串 | 不使用 hex JSON number；二进制表示可用 32 字节大端 canonical hex |

`hash_to_fr` 定义：

```text
hash_to_fr(domain, value) =
    Fr::from_le_bytes_mod_order(SHA256(domain_utf8 || 0x00 || value_utf8))
```

字符串 ID 采用原始 UTF-8 字节，不做 Unicode normalization、不做大小写折叠。

---

## 3. 规范字段表

### 3.1 账户级 `state_commit_i`

`state_commit_i` 覆盖账户自身标量状态与直接父账户绑定，共 15 个 Poseidon 输入元素：

| 位置 | 字段 | 编码 |
|---:|---|---|
| 0 | domain | `DOMAIN_STATE_ACCOUNT` |
| 1 | schema_version | `u64(1)` |
| 2 | `allocation_id_i` | `hash_to_fr(DOMAIN_ID, allocation_id_i)` |
| 3 | `parent_present` | bool；根账户为 `0`，非根为 `1` |
| 4 | `parent_allocation_id_i` | present 时为 ID Fr；根账户为 `0` |
| 5 | `A_i` | `u64` |
| 6 | `C_i` | `u64` |
| 7 | `D_i` | `u64` |
| 8 | `L_i` | `u64` |
| 9 | `Q_i` | `u64` |
| 10 | `F_i` | `u64` |
| 11 | `R_i` | `u64` |
| 12 | `version_i` | `u64` |
| 13 | `epoch_i` | `u64` |
| 14 | `status_i` | 账户状态枚举 |

说明：

- `A/C/D/L/Q/F/R` 全部进入承诺边界；守恒公式仍为 `A = D + L + Q + F + R`，`C` 单独作为审计字段进入承诺，不替代 `D`；
- `R_i` 仍是账户 i 自身向直接父账户的累计回收流出，不聚合后代 `R`；
- 父账户为空与父账户 ID 映射为 `0` 这两种情况由 `parent_present` 区分；
- 账户 ID 或父账户变化都必须改变 `state_commit_i`。

### 3.2 子边集合 `edge_set_commit_i`

`edge_set_commit_i` 绑定某账户直接子 allocation edge 的集合。数组按 `edge_id` 的原始 UTF-8 字节字典序升序排列，禁止重复，长度 `count` 必须进入承诺。

| 位置 | 字段 | 编码 |
|---:|---|---|
| 0 | domain | `DOMAIN_EDGE_SET` |
| 1 | schema_version | `u64(1)` |
| 2 | parent allocation ID | `hash_to_fr(DOMAIN_ID, allocation_id_i)` |
| 3 | `count` | `u64` |
| `4+6k` | `edge_id_k` | ID Fr |
| `5+6k` | `child_allocation_id_k` | ID Fr |
| `6+6k` | `edge_status_k` | 边状态枚举 |
| `7+6k` | `edge_version_k` | `u64` |
| `8+6k` | `closed_present_k` | bool |
| `9+6k` | `closed_version_k` | present 时 `u64`，否则 `0` |

`k = 0..count-1`。改变顺序、删除/新增边、改变 count、改变 edge status/version/closed_version 都必须改变承诺。`count` 只是本契约中的长度绑定；协议级 `MAX_CHILD_EDGES` 与 closure 深度上限留待 B.4，不得在本阶段假设。

### 3.3 枚举映射

| 类型 | 值 | 编码 |
|---|---:|---:|
| account status | `ACTIVE` | 1 |
| account status | `FROZEN` | 2 |
| account status | `CLOSED` | 3 |
| edge status | `ACTIVE` | 1 |
| edge status | `PENDING` | 2 |
| edge status | `SUSPENDED` | 3 |
| edge status | `EXPIRED` | 4 |
| edge status | `REVOKED` | 5 |
| edge status | `CLOSED_RECLAIMED` | 6 |

枚举值属于编码契约。新增状态必须提升 schema version 并扩展映射表；旧版本 verifier 遇到新值必须拒绝，不得按未知整数接受。

### 3.4 授权/执行用 `allocation_state_commit_i`

`allocation_state_commit_i` 是 DelegationState 与 ExecutionRequest 中使用的派生承诺，共 5 个输入：

| 位置 | 字段 | 编码 |
|---:|---|---|
| 0 | domain | `DOMAIN_ALLOCATION_STATE` |
| 1 | schema_version | `u64(1)` |
| 2 | `allocation_id_i` | ID Fr |
| 3 | `state_commit_i` | 账户级承诺 Fr |
| 4 | `edge_set_commit_i` | 子边集合承诺 Fr |

依赖关系：

```text
account fields ──> state_commit_i
child edges    ──> edge_set_commit_i
state_commit_i + edge_set_commit_i ──> allocation_state_commit_i
```

`state_commit_i` 与 `allocation_state_commit_i` 不可互换：

| 名称 | 覆盖范围 | 使用位置 |
|---|---|---|
| `state_commit_i` | 账户自身字段 + 直接父账户绑定 | 账户账本行、局部状态更新 |
| `edge_set_commit_i` | 直接子 edge 集合 | 父子关系与边版本审计 |
| `allocation_state_commit_i` | 上述两者 | DelegationState / ExecutionRequest / 新 Groth16 关系 |

A 阶段所说“`allocation_state_commit` 覆盖 `A/C/D/L/Q/F/R/version/epoch/status`”在此通过 `state_commit_i` 传递满足，同时额外绑定账户 ID、父 ID 与 edge 集合。

### 3.5 版本兼容规则

1. 所有承诺输入都包含 `schema_version` 与版本化 domain；
2. 新增字段、改变字段顺序、改变枚举值、改变可选字段编码、改变 ID 映射或改变 Poseidon 参数，必须提升 `_V2` domain 与 `schema_version = 2`；
3. verifier 与状态服务必须 pin 同一 domain 与 schema version；
4. 不允许同一次交易混用不同版本承诺；
5. 旧版本承诺不能被新版本 verifier 静默接受；必须显式迁移并重新计算；
6. B.1 不实现迁移逻辑，只冻结兼容规则。

---

## 4. 跨模块测试向量

向量由仓库外 Arkworks 0.5 参考生成器计算，复用 §2.1 的 Poseidon 参数。生成器源码 SHA256：

```text
Cargo.toml : ee589703247c490131587f681057fe9681df705786cd8dcff2541d06deac19b1
src/main.rs: ca57d6fd5c9b6d40ba6f2be6b08b1b05b8eeac7184dfc72abcc7ed943eedc454
vectors    : adf65b1059dca983ca7423af3796acce91882f99b2acbe4f416a338a8b139bd4
```

生成器不在本提交中；本报告固定全部输入与期望输出，状态服务和电路 gadget 必须按契约自行实现并复现。参考生成结果连续两次完全一致。

### 4.1 TV1 基准输入

```text
allocation_id        = root/agent-A/child-B
parent_allocation_id = root/agent-A
A=100, C=30, D=10, L=50, Q=20, F=15, R=5
version=12, epoch=1000, status=ACTIVE(1)
edge_id=edge-a-b, child_allocation_id=root/agent-A/child-B
edge_status=ACTIVE(1), edge_version=7, closed_version=null
```

`state_commit_i` 的 Poseidon 输入十进制序列：

```text
4725583337906922613853419973578657112260787569183109712,
1,
43411356022710210749285789164571751746041947344696403274556519386082981825506,
1,
42488948654130743451576971014361568608972683869449913977187138953367968264379,
100,30,10,50,20,15,5,12,1000,1
```

期望输出：

```text
TV1_STATE_COMMIT_DEC=18912840317538739577424479416131682824097310760032223732903286481774386327848
TV1_STATE_COMMIT_HEX=0x29d049cc53ed264d81d89e42cdb92b0e859f8f13639a6f2c0a85305a2f27b128
```

`edge_set_commit_i` 的期望输出：

```text
TV1_EDGE_SET_COMMIT_DEC=32197595840327656795957200049275500218507528967654611003787492994435081491792
TV1_EDGE_SET_COMMIT_HEX=0x472f3185486cd75b8357e48093bc893c82465427f4591cf9f87f34588a92d550
```

`allocation_state_commit_i` 的期望输出：

```text
TV1_ALLOCATION_STATE_COMMIT_DEC=24418152768489073143006486419461776852448634047983966200634009743903238390740
TV1_ALLOCATION_STATE_COMMIT_HEX=0x35fc2f485f800b9d1a8843ab7ab42096471e405fd04baa0727422edbdbe803d4
GADGET_CONFORMANCE_VECTOR=TV1_ALLOCATION_STATE_COMMIT
```

TV1 是状态服务 native 实现与未来电路 gadget 的一致向量。任何实现若对 TV1 得到不同输出，视为编码或 Poseidon 调用不一致，不得进入集成测试。

### 4.2 差异向量

| 向量 | 变化 | 期望输出 |
|---|---|---|
| TV2 | 交换 `A=100,C=30` 为 `A=30,C=100` | `0x6690916c8c1b76d829e765fad0f5aa595a390d89bd1504cdaa2162d9777b5b74` |
| TV3 | domain 改为 `P2_5_1_STATE_ACCOUNT_V2_TEST` | `0x0a3b76cab60e0a1c3f9d369537469713dbea00de7f0841a448810b2cda5b1283` |
| TV4 | `allocation_id` 改为 `root/agent-A/child-C` | `0x675ab62b42a3dea56db7e34d9533eab366ea1c4bbf2af40190626241167df595` |
| TV5 | parent 改为 `root/agent-Z` | `0x2d46886706c0e985381d7ecfeb9ceaf8c34d35d3de687a7f84dda6389786624e` |
| TV6 | `Q=21,F=14` | `0x7330de5a1abd8f5468962dc80ba50ab94683a61bf7307ba34d568efdaa06fa83` |
| TV7 | `version=13` | `0x64ac8250683181ba7a59d644a61b684a4ff1e4d3d85d6971a00f6eb40f8c2c83` |
| TV8 | `status=FROZEN(2)` | `0x20c30d6b9ff681bdf635b39cb5af3df28c5f94f56135b5d242347d683039a69f` |
| TV9 | edge `closed_version` 从 null 改为 present `0` | `0x479d59974ab07ce06745663fdb5e7fd23bdf851d4a1bba9570c3ce77b962311f` |

TV2–TV8 是 `state_commit_i` 差异向量；TV9 是 `edge_set_commit_i` 差异向量。所有差异值必须不同于 TV1 对应承诺；若相等，则编码存在碰撞或字段未真正进入承诺。

### 4.3 必测断言

1. 同一状态、同一编码连续计算两次得到同一承诺；
2. 字段交换后承诺不同；
3. domain 改变后承诺不同；
4. allocation ID 或 parent ID 改变后承诺不同；
5. 金额、version、status 改变后承诺不同；
6. optional null 与 present `0` 不同；
7. `state_commit_i` 改变会改变 `allocation_state_commit_i`；
8. `edge_set_commit_i` 改变会改变 `allocation_state_commit_i`；
9. 状态服务 native 与电路 gadget 对 TV1 输出一致；错误公开承诺必须被约束拒绝。

第 9 项是后续电路实现的合规要求，不是本阶段已通过的 gadget 测试。

---

## 5. A 阶段待办状态更新

本阶段只标记真正解决的一项：

- `BUDGET_ALLOCATION_AND_CONCURRENCY.md` §11 第 1 项：`state_commit` / `allocation_state_commit` 的域分隔与字段顺序，标记为 `B.1_CONTRACT_FROZEN`；
- `P2_5_1_A_1_BUDGET_CONSERVATION_CORRECTION.md` §11 第 1 项：同样标记为 `B.1_CONTRACT_FROZEN`。

未标记其他项；B.2–B.7 的问题均未完成。

---

## 6. 未解决问题

以下问题明确保留，不用假设冒充结论：

1. 真实数据库 Allocation Ledger 中 `state_commit` 列的持久化与版本元数据尚未实现；
2. Groth16/Arkworks 电路 gadget 尚未实现；TV1 是必须匹配的契约向量，不是已通过的 gadget 测试；
3. `u64` 到域元素后的 64 位范围约束尚未在电路中实现；
4. `MAX_CHILD_EDGES` 与 closure 深度上限属于 B.4；
5. `Q/R` 是否独立公开承诺属于 B.3；
6. `operation_id` / `consumption_id` / Receipt / Journal 精确绑定属于 B.5；
7. Joint Action 多父冻结级联属于 B.6；
8. checkpoint 与抗回滚属于 B.7；
9. 当前状态与账本新鲜度仍由状态服务负责，本契约不提供当前性证明；
10. 不声称 Poseidon 参数选择本身经过本阶段形式化安全证明。

---

## 7. 验证级别与边界

本阶段包含：

- 只读源码与文档审计；
- 编码契约冻结；
- native Poseidon 参考测试向量生成与确定性复核；
- A 阶段待办状态的最小同步。

本阶段不包含：

- 真实 SQLite / PostgreSQL 实现；
- Groth16 gadget 或 R1CS 实现；
- 与 O2 冻结电路的任何合并；
- ZK soundness、ZK 隐私或性能结论；
- 完整 Allocation Ledger。

最终状态：

```text
P2_5_1_B_1 = READY_FOR_INDEPENDENT_REVIEW
```
