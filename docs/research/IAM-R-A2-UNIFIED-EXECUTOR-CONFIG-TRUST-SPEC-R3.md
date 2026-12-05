# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3

**统一 Executor 配置信任规范（R3 收敛版）**

- **目标状态**：`READY_FOR_INDEPENDENT_DESIGN_REVIEW`
- **性质**：纯设计收敛；不实现代码、不改源码/测试/脚本、不提交推送、不运行测试。
- **输入材料**（四份）：
  1. `docs/research/IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN.md`（HEAD blob `feec84c5…`）
  2. `docs/research/IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R1.md`（HEAD blob `58fec425…`）
  3. `docs/research/IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R2.md`（HEAD blob `74c6d4e8…`）
  4. 仓库外 `D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-INDEPENDENT-REVIEW.md`（裁决 `APPROVED_WITH_CONDITIONS`，C1–C6）
- **R-A2 历史源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（涉及源码处均以此为准，行号对应基线）
- **仓库**：`D:/Research/_publish/online-agent-budget-lab`

> **证据等级**：`SRC` 固定源码事实（路径+符号+基线行号）；`TEST` 测试源码断言；`TEST-RUN` 本轮实际运行测试；`ARCH` 设计推论/规范；`UNKNOWN` 缺乏证据；`TODO` 尚未实现。
> **本轮未运行测试，全文不含 `TEST-RUN`。** 所有机制性安全保证均为 `ARCH`/`DESIGN_REQUIRED`（本文统一记为 `ARCH`，表示规范而非既成事实）；当前代码不具备的记为 `TODO`。所有 Windows 真实行为记为 `UNKNOWN`，不把设计写成已实现，不把计划测试写成已执行。

---

## 0. 收敛原则与本轮最重要的裁决（前置摘要）

本轮把初版、R1、R2 与独立审查的分散决策收敛为**一份**可冻结规范，并关闭 C1–C6。四项关键裁决先行列出，后文逐节展开：

1. **C1 命名消歧**：废弃跨维度复用的"方案 A/B/C/D"编号，统一为四个对象名 `EXECUTOR_CONFIG_DIRECTORY_MODEL` / `DEPLOYMENT_MANIFEST_MODEL` / `LOCAL_TRUST_ROOT_MODEL` / `MONOTONIC_VERSION_ANCHOR_MODEL`（§3–§6）。语义组合固定为：独立 Executor 配置目录 + ADMIN 签名清单 + Executor 只读本机信任根 + 独立持久化版本锚点。

2. **C2 激活提交点（本轮最高优先级，也是与独立审查建议的实质分歧点）**：
   - 独立审查 C2 建议"`min_config_version` 仅在两端 ACTIVE 后推进"；任务包 §5.3 推荐"先写入单调锚点，后两端 ACTIVE"。**两者顺序相反**。
   - 本轮**选择"提交点先于 ACTIVE"**（与任务包推荐方向一致），但**修订独立审查的建议**，理由见 §7.1：先 ACTIVE 后推进会留下一个**无法用本机软件闭合的回滚窗口**，而提交点先行只留下一个**可缓解的暂不可服务窗口**；安全性优先于可用性。
   - 关键机制修订：`min_config_version` **不再作为独立可变字段写入**，而是**从已原子落盘的 commit record 派生**（`effective_min = max(信任根 min_base, max(已提交 commit 的 config_version))`）。"推进锚点"与"提交激活决定"合并为**同一原子事件**，从根本上消除"两个步骤谁先谁后"的窗口。

3. **C5 激活记录与物理隔离**：激活决定 `commit record` 必须绑定双端配置摘要；激活前**强制重新验签**（防 READY 后被替换）；STAGED 与 ACTIVE 使用物理分离的持久化记录；严格区分"逻辑状态 ACTIVE"与"允许对外服务（is_serving）"，单边 ACTIVE 不放行（§7、§8）。

4. **C3/C4/C6**：ACL 规则 1 检查对象改为 `allowed_read_sids ∪ allowed_write_sids`（`service_sid` 仅作语义锚点，不再强制 DACL allow ACE），并区分三层检查（§9）；`STALE` 与密钥 `RETIRED`/`REVOKED`、`ARCHIVED`、`HISTORICALLY_VALID`、`CURRENTLY_AUTHORIZED` 分属四个正交维度（§10–§11）；Windows 实测设计但**不执行**（§12）。

**冻结边界**：本规范批准后仅表示设计收敛完成、可进入独立设计审查；**不**解除 H1′/H2 `DESIGN_HOLD`，**不**进入生产装配，**不**进入 R-B/R-C，**不**宣称生产级安全。

---

## 1. 设计目标与范围

### 1.1 目标

在 M2 双账户模型下，为 Executor 本地身份映射配置定义一套**统一、无歧义、可实现、可测试**的信任规范，覆盖：配置目录、部署清单、本机信任根、单调版本锚点、双边激活协议、ACL 契约、密钥生命周期、历史证据边界、Windows 实测计划。

### 1.2 范围内 / 范围外

| 范围内（本规范定义） | 范围外（明确不推进） |
|---|---|
| Executor 配置目录模型、权限归属 | 生产装配代码实现（`PRODUCTION_WIRING_ABSENT`，`SRC`） |
| 部署清单字段与验证顺序 | R-B Store 归属（`executions` 无 executor_id 列，`SRC`） |
| 本机信任根存储与字段 | R-C Receipt V4 / `(executor_id, key_id)` 注册表 |
| 单调锚点与激活提交协议 | 历史 Journal 密钥归档的**载体实现** |
| `from_config_file()` / ACL 接口契约 | 修改 R-A2 已冻结源码、C2-C1-R1-R2 |
| 密钥生命周期、历史证据验证边界 | 解除 H1′/H2 `DESIGN_HOLD` |
| Windows 双账户实测**计划**（不执行） | 声称生产级 Windows 身份隔离或跨存储原子性 |

### 1.3 身份域不混淆（贯穿全文的硬约束）

| 主体 | 语义 | 不得混同 |
|---|---|---|
| `journal_service_sid` / Service 进程 | Journal Service 的 Windows Service SID；清单中的语义锚点；Named Pipe 服务端调用者认证的基准 | 不得当作 Executor 配置目录的 DACL allow 主体强制项（C3）；不得塞进 `allowed_sids` 放宽语义 |
| Executor SID / 登录账户 | 运行 Executor 的 OS token SID；本地身份解析的输入（`resolve()`，`SRC`） | 不得写配置、不得改 DACL/owner；不得充当 `service_sid` 信任锚点 |
| 部署主体（ADMIN 签名者） | 在可信环境生成/签名/部署清单与配置的主体 | 与 Service SID、Executor SID 语义独立 |
| Administrators / SYSTEM | 平台 TCB；代码层无法防御 | 保留 FullControl，但不得充当 `service_sid` 或 `allowed_write_sids` 中的部署主体 |

> Service Named Pipe 调用者认证（`journal_ipc.py` / `journal_service.py`，`SRC`）与 Executor 本地进程身份认证（`journal_identity.py:701-733` `resolve()`，`SRC`）是**两条独立链路**，不得混为一谈；清单信任根与 Journal 验签信任根同样是两条独立链路（R1 §6.2，`ARCH`）。

---

## 2. 威胁模型与信任边界

### 2.1 四类信任对象（C1 消歧后的稳定命名）

| 对象 | 规范名 | 作用 |
|---|---|---|
| Executor 配置目录 | `EXECUTOR_CONFIG_DIRECTORY_MODEL` | 普通配置的存储与访问控制边界 |
| 部署清单 | `DEPLOYMENT_MANIFEST_MODEL` | 经 ADMIN 信任密钥认证的配置绑定对象 |
| 本机信任根 | `LOCAL_TRUST_ROOT_MODEL` | 清单签名公钥与信任策略的本地可信起点 |
| 单调版本锚点 | `MONOTONIC_VERSION_ANCHOR_MODEL` | 独立于普通配置和清单的单调提交状态 |

### 2.2 攻击者能力分级（承接 R2 §3.2，行号对应基线）

| # | 能力 | 配置篡改 | 锚点回滚 | 签名伪造 | 可检测性 | 来源真实性 | 保证边界 |
|---|---|---|---|---|---|---|---|
| 1 | 普通账户 | 不能（正确 ACL） | 不能（锚点只读） | 不能 | 验签/digest 失败 | 保持 | `ARCH` |
| 2 | 其他 Executor | 不能读则不能写 | 不能 | 不能 | DACL 形状检查（**仅形状**，`SRC` `journal_fileacl.py:274-395`） | 保持（前提 DACL 正确） | `ARCH`+`UNKNOWN` |
| 3 | Executor 进程被攻陷 | 不能（无写/DACL/owner 权、非 owner） | 不能（锚点只读） | 不能（无私钥） | 验签 + 版本比较 | 保持（非管理员运行 + DACL 正确） | `ARCH`+`UNKNOWN` |
| 4 | 本机 Administrators 失陷 | 能（取 owner/改 DACL） | 能（写信任根/删 commit） | 能（自有 key 重签） | 本地不能，须带外审计 | **失效** | `ARCH` |
| 5 | SYSTEM 失陷 | 能（TCB） | 能 | 能 | 本地不能 | **失效** | `ARCH` |
| 6 | 整机磁盘快照恢复 | 能 | 能（快照含旧根/旧锚点） | 不能（无私钥），旧签名重放 | 本地不能；仅外部单调可 | 签名仍真，**新鲜性失效** | `ARCH`+`UNKNOWN` |
| 7 | 同时替换配置+本地版本状态 | 能（同域时） | 能（锚点非独立域时） | 不能，可重放旧签名 | 仅锚点独立域可检测 | 前提破坏即失效 | `ARCH` |

**源码自证**：`journal.py:36-43` 注释明确"分离文件 + 分离密钥提供组件隔离，但不证明抗回滚；真正的 B2 抗回滚需要独立信任域，那是部署要求，不是本文件可断言的属性"（`SRC`）。

### 2.3 四种保证必须分离（`ARCH`）

1. **ACL 防篡改**：防场景 1–3；等价于"形状/路径受控"，不是有效访问证明。
2. **签名认证**：证明内容由持私钥者签发且未改；**不证明新鲜**（挡不住旧签名重放）。
3. **外部单调状态**：锚点置于 Executor 不可写、重启持久的信任域，可挡场景 3 与部分 7；同域（场景 4/5/6）则失效。
4. **硬件/远程防回滚**：场景 6/7 唯一真正解；引入运维代价，属未来 `DESIGN_REQUIRED`。

**最小保证边界**（本研究系统）：信任根未失陷时的来源真实性 + Executor 进程级不可回滚。不保证管理员/SYSTEM 失陷、整机快照回滚、信任根私钥泄露后的来源真实性（`ARCH`）。

---

## 3. 配置目录模型 `EXECUTOR_CONFIG_DIRECTORY_MODEL`

> 关闭 C1（配置目录维度命名）、承接初版 §5 方案 B、R1 §5。当前 deploy 脚本对 Executor 显式 DENY（`scripts/setup_journal_service_acl.ps1:55` `/deny "*$DenySid:(OI)(CI)(RX,D,W)"`，`SRC`），与"Executor 可读"结构性冲突，故本模型为**目标规范**，`TODO`。

### 3.1 四个对象属性表（C1 要求逐对象给出）

| 属性 | `EXECUTOR_CONFIG_DIRECTORY_MODEL` |
|---|---|
| 所有者（Owner） | ADMIN 部署主体；或 Administrators / SYSTEM（平台 TCB） |
| 读者（Read） | **当前 Executor SID（必须）**；Service SID 可选（双边校验）；SYSTEM/Admins 作为 TCB |
| 写入者（Write） | 仅 ADMIN 部署主体，且仅在部署/更新期；**不含** Executor SID / Service SID / broad |
| 认证方式 | 清单签名（来源）+ digest（内容一致）+ ACL（访问控制） |
| 防篡改机制 | PROTECTED DACL + 无继承 ACE + Executor 无 Write/DELETE/WRITE_DAC/WRITE_OWNER |
| 防回滚能力 | **本身无**；依赖 `MONOTONIC_VERSION_ANCHOR_MODEL`（§6） |
| 失陷边界 | 管理员/SYSTEM 失陷后可改写；本机 ACL 无法防御 |

### 3.2 三条硬规则

1. **Executor 可读不可写**：Executor SID 必须持有对配置文件与父目录的 Read/traverse ACE，且**不得**出现 DENY ACE 覆盖其读取（`ARCH`+`UNKNOWN`，真实访问须 §12 实测）。
2. **父目录与文件双 PROTECTED**：目录与文件均为 PROTECTED DACL，阻断继承 ACE；拒绝 reparse point 与路径替换（`ARCH`+`UNKNOWN`）。
3. **目录隔离**：Executor 独立配置目录与 Service 私有配置目录（`ConfigDir`/`StateDir`）**不同目录、不同 DACL 边界**；不复用 Service-only 目录策略（`ARCH`）。

---

## 4. 部署清单模型 `DEPLOYMENT_MANIFEST_MODEL`

> 承接 R1 §6.1、R2 §5.1。字段全部 `TODO`（基线无清单，`SRC`）。

### 4.1 四个对象属性表

| 属性 | `DEPLOYMENT_MANIFEST_MODEL` |
|---|---|
| 所有者 | ADMIN 部署主体 |
| 读者 | Service、Executor（验签需读）；SYSTEM/Admins TCB |
| 写入者 | 仅 ADMIN 部署主体 |
| 认证方式 | ADMIN 清单签名私钥签名；Executor 按信任根 `key_id` 取公钥验签（`ARCH`） |
| 防篡改机制 | 签名覆盖全部字段；规范化体 digest（`canonical.py:80-84` 原语可复用，`SRC`） |
| 防回滚能力 | 依赖锚点版本比较；签名**不证明新鲜** |
| 失陷边界 | 清单签名私钥泄露或信任根被替换后失效 |

### 4.2 清单 body 最小字段（`DESIGN_REQUIRED` / `TODO`）

```
schema, deployment_id, config_version,
journal_service_sid, executor_sid, executor_id,
service_config_digest, executor_config_digest,
signing_key_id, manifest_digest,
not_before?, not_after?
```

- `manifest_digest` = 清单规范化体（不含 `signature_b64`）的 sha256。
- `signing_key_id` 仅作**索引**，公钥从信任根按 `key_id` 取；清单声明不授权（`ARCH`）。
- 五字段语义在 §4.3 固定。

### 4.3 五个标识的精确定义域（关闭独立审查 A-6）

| 字段 | 定义域 | 谁写 | 谁验 | 能否由 Executor 改 |
|---|---|---|---|---|
| `deployment_id` | 部署实例标识；完整重部署才更换 | ADMIN（清单+信任根一致） | 两端比对信任根 | 不能 |
| `config_version` | 同一 `deployment_id` 内单调递增整数 | ADMIN（清单） | 两端比较 `effective_min` | 不能（改后 digest 不符） |
| `manifest_digest` | 清单规范化体 sha256 | 计算得出 | 两端与配置内绑定值比对 | 不能 |
| `key_id` | 签名密钥索引，映射到信任根公钥 | ADMIN（信任根） | 两端按 id 取公钥 | 不能（声明不授权） |
| `activation_id` | 部署内单调递增的激活序号；防重放 | 激活主体（commit record） | 两端比对 commit | 不能 |

> `activation_id` 与 `config_version` **不同义**：前者标识"第几次切换"，后者标识"配置版本"。一次 `config_version` 升级对应唯一一次 `activation_id`，但反向不要求（如同一版本因恢复重激活可产生新 `activation_id`——此情形须 ADMIN 签发，`ARCH`）。

---

## 5. 本机信任根模型 `LOCAL_TRUST_ROOT_MODEL`

> 承接 R2 §3。采用 R2 方案 A（本机 ACL 保护文件）作为研究系统最小可行；本模型为**目标规范**，`TODO`。

### 5.1 四个对象属性表

| 属性 | `LOCAL_TRUST_ROOT_MODEL` |
|---|---|
| 所有者 | ADMIN 部署主体 / Administrators / SYSTEM |
| 读者 | Executor（**只读**） |
| 写入者 | 仅 ADMIN 部署主体独占写；Executor 只读 |
| 认证方式 | 自身由 ADMIN 带外安装；其内公钥用于验清单 |
| 防篡改机制 | PROTECTED DACL + Executor 只读 |
| 防回滚能力 | 单独**不足**（快照可回滚整个信任根）；与锚点 §6 组合提供进程级不可回滚 |
| 失陷边界 | 管理员/SYSTEM 失陷、整机快照回滚后失效 |

### 5.2 信任根最小字段（`DESIGN_REQUIRED` / `TODO`）

```
schema, deployment_id, min_base_version,
key_id -> { public_key_b64, state, not_before?, not_after? }
```

- `state ∈ {ACTIVE, RETIRED, REVOKED, COMPROMISED}`（R2 §6.2）。
- `min_base_version`：锚点基线（见 §6.2），**不是**完整 `min_config_version`。

### 5.3 信任根安装、读取与失效（`ARCH`）

1. 首次安装：ADMIN 带外写入，PROTECTED DACL，Executor 只读。
2. Executor 启动：读信任根 → 按 `key_id` 取公钥 → 检查 `key_id` 非 REVOKED/COMPROMISED → 验清单。
3. 验证失败 / 未知 key / 已撤销 key：一律 **fail closed**（`DESIGN_REQUIRED`）。
4. 信任根被替换：来源真实性失效，仅余本地一致性与 OS token 绑定；整机快照恢复在方案 A 下**无法本地检测**（`UNKNOWN`），须带外核对或升级到 TPM/远程（`DESIGN_REQUIRED`）。

---

## 6. 单调版本锚点 `MONOTONIC_VERSION_ANCHOR_MODEL`（C2 第一部分：提交点）

> **本规范最重要的一节。** 按任务包要求，先确定激活提交点，再推导状态机（§7）与故障时序（§8）。

### 6.1 为什么"仅加版本字段"不够（`ARCH`；承接 R1 §4.1）

能替换配置文件的攻击者同样能替换版本字段；若旧配置自带旧签名清单，仍会通过验签。因此防回滚必须同时具备：① 清单签名；② Executor 不可写、重启持久的**单调锚点**；③ 单调版本比较。三者缺一不可。

### 6.2 关键设计决策：锚点从 commit record 派生，而非独立写入（`ARCH`）

**定义 `effective_min_config_version`（有效最低可接受版本）**：

```
effective_min = max(
    trust_root.min_base_version,
    max(c.config_version for c in committed_records
        if c.deployment_id == current_deployment_id)
)
```

其中 `committed_records` 是已原子落盘的 `commit record` 集合。`commit record` 结构见 §7.2。

**这一定义带来的性质**（`ARCH`）：

1. **"推进锚点"与"提交激活决定"是同一事件**：追加一条 commit record 即同时完成版本提升与激活提交，不存在"先推锚点"和"后推锚点"两个可分离的步骤。从根本上消除了独立审查 C2 所称"过早/过晚推进"的双步骤窗口。
2. **单调性天然成立**：commit record 只追加、不修改、不删除；`activation_id` 与 `config_version` 在 `deployment_id` 内单调递增。删除/篡改 commit record 需要信任域写权限，落入场景 4/5/6 的保留边界。
3. **与 ACL 严格区分**：锚点是**独立持久化状态对象**，不是文件 ACL 属性（`ARCH`）；不可把"ACL 保护"当作"硬件级抗回滚"。

### 6.3 锚点存储位置与更新主体（`DESIGN_REQUIRED` / `TODO`）

- 存放：与信任根**同一 PROTECTED DACL 可信域**，Executor 只读，ADMIN 独占写；**不得**放在 Executor 可写的配置目录。
- 更新主体：ADMIN 部署主体 / 专责激活主体，通过追加 commit record 更新；只升不降。
- 降级：不允许通过改字段降级；确需降级须 ADMIN 重新签发信任根（更换 `deployment_id`）并留审计记录（`ARCH`）。

### 6.4 四种单调实现的防御能力（`ARCH`）

| 实现 | 能防 | 不能防 |
|---|---|---|
| 普通进程级本机持久化（内存/普通文件） | 无可靠防回滚 | 场景 1–7 全部 |
| ACL 保护的本机状态（本规范方案） | 场景 1–3（普通账户/其他 Executor/被攻陷 Executor 进程） | 场景 4–7 |
| TPM/硬件单调状态 | 场景 1–6（含整机快照，程度 `UNKNOWN`） | 场景 7 中硬件策略被绕过时 |
| 远程独立单调状态 | 场景 1–7（服务状态独立） | 离线可用性；服务失陷 |

本规范选第二行作为研究系统最小可行；第三、四行列为 `DESIGN_REQUIRED` 未来升级，`UNKNOWN` 保留。

---

## 7. 双边激活协议（C2 第二部分 + C5：提交点先于 ACTIVE）

### 7.1 提交点顺序裁决：为什么"提交点先于 ACTIVE"（关闭 C2 的顺序分歧）

独立审查 C2 建议"`min_config_version` 仅在两端 ACTIVE 后推进"，理由是"过早推进卡死恢复"。本轮**不采纳该顺序**，选择**提交点（含派生锚点推进）先于两端 ACTIVE**，理由如下（`ARCH`）：

**分析两种顺序留下的窗口：**

| 顺序 | 提交点落盘后、切换完成前的窗口性质 | 是否违反安全性质 | 是否可闭合 |
|---|---|---|---|
| **X：先 ACTIVE，后推进锚点**（独立审查建议） | min 仍为旧值，两端已是新版本；旧版本配置+旧签名仍满足 `>= min` | **违反"不允许已提交版本回退"**：窗口内若新配置损坏/被替换，重启回退到旧版本且通过验签，回滚不可检测 | 本机软件**无法闭合**：跨进程/跨文件系统无法把"两端 ACTIVE"与"推进锚点"原子化；推进动作本身崩溃会使窗口永久开放 |
| **Y：先提交点（派生 min），后两端 ACTIVE**（本规范选择） | min 已提升，两端生效配置仍是旧版本（旧版本 `< min`，已失效），新版本已 STAGED | **不违反任何安全性质**：此窗口内系统**拒绝新请求**（暂不可服务），只是可用性代价 | **可缓解**：恢复方向唯一（向前完成新版本），不会回退；卡死风险通过前置条件（提交前确认新配置已双端验证且持久存在）与同域原子写入缓解 |

**裁决**：选 **Y**。安全性（防回滚）优先于可用性（暂不可服务）。顺序 X 的回滚窗口在本机软件条件下本质不可闭合；顺序 Y 的暂不可服务窗口可通过协议条件缓解到"可信域失陷"这一保留边界（§8.5 给出具体缓解）。

> 本轮对独立审查 C2 的**实质修订**：把"先 ACTIVE 后推进"改为"提交点先行 + min 从 commit 派生"，从而既满足 C2 "不让过晚推进开放回滚"，又通过"提交前置条件"回应 C2 "不让过早推进卡死恢复"。这是 R3 相对独立审查的关键收敛结论。

### 7.2 激活对象 `commit record`（C5：绑定双摘要）

```
commit_record = {
  schema, deployment_id, activation_id, config_version,
  manifest_digest,
  service_config_digest,        # C5：必须绑定
  executor_config_digest,       # C5：必须绑定
  root_key_id, manifest_key_id,
  decided_by,                   # 激活主体
  decided_at?,                  # 可选时间证据
  signature_b64                 # 激活主体/ADMIN 签名
}
```

- 字段归属：ADMIN 签名覆盖 `deployment_id`/`config_version`/双 digest/`activation_id`/`key_id`（清单签名）；本机信任根验证 `root_key_id`/`manifest_key_id` 状态；Service 持久化 `service_config_digest` 相关记录，Executor 持久化 `executor_config_digest` 相关记录，两者共见同一 `commit record`（`ARCH`）。
- `activation_id` 在 `deployment_id` 内单调且唯一；已用 id 拒绝复用（防重放，`DESIGN_REQUIRED`）。

### 7.3 激活前置条件（C5：激活前重新验签）

提交点落盘前，激活主体必须**重新**验证（不依赖此前 READY 的结论）：

1. 两端 STAGED 配置重新计算 digest，与清单 `service_config_digest`/`executor_config_digest` 比对一致（防 READY 后被替换，`DESIGN_REQUIRED`）。
2. 两端 READY 报告经认证（签名或认证通道）且仍有效（`DESIGN_REQUIRED`）。
3. 清单验签通过，`deployment_id` 与信任根一致，`config_version >= effective_min`，`key_id` 非撤销。
4. 新配置已双端 VERIFIED 且**持久存在**（§8.5 卡死缓解的关键前置）。

任一不满足 → 拒绝提交，进入 `RECOVERY_REQUIRED`，不放行新请求。

### 7.4 八状态定义（C4：STALE 不含密钥/归档语义）

> 状态机由 §6.2 提交点定义**推导**而来：提交点落盘 = `ACTIVE` 的前置；两端应用 commit = 各自进入 `ACTIVE`。

| 状态 | 含义（单一语义） | 持久化位置 | 转换主体 | 失败目标 |
|---|---|---|---|---|
| `UNINITIALIZED` | 无有效配置或信任根未装载 | 无/空标记 | ADMIN | 自身 |
| `STAGED` | 新配置已预部署到两端 staging，未验证 | 两端 staging 文件 | ADMIN | `RECOVERY_REQUIRED` |
| `VERIFIED` | 本端验签/核对 digest/版本/key 状态通过，未报 READY | 结果内存或带签名证据（`TODO`） | Service/Executor 各自 | `RECOVERY_REQUIRED` |
| `READY` | 两端 VERIFIED 且 digest 一致，已报 READY，待提交 | 认证后的 READY 报告 | Service/Executor 各自 | 退回 `VERIFIED`/`RECOVERY_REQUIRED` |
| `ACTIVE` | 已提交 commit record，本端切换到其引用配置 | `activation_id` + 生效配置引用 | 激活主体提交，各端应用 | `RECOVERY_REQUIRED` |
| `STALE` | 曾被 ACTIVE，已被更新 `activation_id` 正常超越；仅供历史验证 | 历史 activation 记录 | 激活主体 | 不回退 |
| `REVOKED` | 因安全撤销/失陷不再接受新请求（密钥或 deployment 撤销） | 信任根 state / 撤销标记 | ADMIN | 保持 |
| `RECOVERY_REQUIRED` | 不一致/验证失败/激活中断；须 ADMIN 干预 | 状态标记 | ADMIN | 保持，不自动切 ACTIVE |

**C4 硬约束**：`STALE` **仅**表示配置版本被正常超越；它**不**表达密钥退役（`RETIRED`）、密钥撤销（`REVOKED`）、历史材料归档（`ARCHIVED`）、历史证据有效性（`HISTORICALLY_VALID`）或当前授权（`CURRENTLY_AUTHORIZED`）。这些是正交维度（§10–§11）。`STALE` 与 `REVOKED` 不重叠。

### 7.5 完整更新流程（10 步，含 C5 前置）

1. ADMIN 在可信环境生成新配置（Service + Executor）与清单。
2. 用清单签名私钥签规范化清单，覆盖 §4.2 字段（复用 `canonical.py:80-84` 原语，`SRC`）。
3. 分别预部署两份配置与清单到两端 **STAGED**（物理分离目录，C5）。
4. 两端各自 VERIFIED：按 `key_id` 取公钥验签 → 核 `deployment_id` → `config_version >= effective_min` → 比对双 digest 与 key 状态。
5. 两端各自报 READY（认证报告，绑定 digest）。
6. **激活主体执行 §7.3 重新验签**（防 READY 后被替换）。
7. **提交 commit record（单一原子事件，含派生 min 推进）**——这是提交点。
8. 两端依据同一 `activation_id` 应用到本地 `ACTIVE`。
9. 旧 `activation_id` 转 `STALE`。
10. 旧配置保留至历史证据不再依赖其密钥（属 R-C 边界）。

### 7.6 逻辑 ACTIVE ≠ 允许对外服务（C5 第 8 点）

定义 `is_serving`（对外服务门控，**所有新请求入口必须检查**，`ARCH`）：

```
is_serving = (local_state == ACTIVE)
          AND (peer_state == ACTIVE)
          AND (local_commit_record == peer_commit_record)   # 同一 activation_id 与双 digest
          AND (key_state 非 REVOKED/COMPROMISED)
```

- Service 侧：在授权/读取路径（`journal_service.py` `_get_entries_from`/`_require_entry_owner`，`SRC`）之前检查 `is_serving`；为假则 fail closed（拒绝新请求）。
- Executor 侧：在 `_require_local_identity()`（`journal_backed_executor.py:711-727`，`SRC`）之前检查 `is_serving`；为假则 fail closed。
- **单边 ACTIVE 不放行**：任一端非 ACTIVE 或两端 commit 不一致，`is_serving=false`，系统进入 `RECOVERY_REQUIRED` 或"激活进行中"，拒绝新请求。

---

## 8. 崩溃恢复与故障时序（C2/C5：从提交点推导）

### 8.1 六种安全性质（任务包 §5.5，`ARCH`）

| # | 性质 | 由哪一机制保证 |
|---|---|---|
| P1 | 不允许已提交版本回退 | 提交点先行 + `effective_min` 从 commit 派生（§6.2/§7.1） |
| P2 | 不允许两端用不同配置摘要对外服务 | `is_serving` 双端 commit 相等检查（§7.6） |
| P3 | 不允许单边 ACTIVE 直接放行 | `is_serving` 门控 + `RECOVERY_REQUIRED`（§7.6） |
| P4 | 不允许激活决定重放 | `activation_id` 单调 + 已用 id 拒绝 + 签名覆盖（§7.2） |
| P5 | 不允许未知版本/未知密钥降级 | `effective_min` 比较 + key state 检查 + fail closed（§5.3/§7.3） |
| P6 | 不允许恢复流程重新执行历史业务请求 | 恢复只推进配置激活，不重放 Journal 条目；历史验证属 R-C（§11） |

**保留边界**（单机软件无法防御，`ARCH`/`UNKNOWN`）：整机快照回滚（场景 6）、管理员/SYSTEM 失陷（场景 4/5）。

### 8.2 八种故障时序

记号：`C_v` = `config_version=v` 的 commit record；`min` = `effective_min`；提交点 = commit record 原子落盘。

#### 时序 1：正常升级（`ARCH`）

| 阶段 | 持久化状态 | 重启可见 | 新请求 | 动作 / 终态 |
|---|---|---|---|---|
| T0 | `C_1` 已提交，min=1，两端 ACTIVE@v1 | 同 | 允许 | — |
| T1–T3 | 两端 STAGED@v2、VERIFIED、READY；min 仍 1 | STAGED 保留 | 允许（v1 仍 serving） | — |
| T4 | 激活主体重新验签通过（§7.3） | — | — | — |
| T5 | **提交 `C_2`（提交点），min→2** | `C_2` 可见 | 拒绝（单边未应用） | 恢复方向唯一：向前 |
| T6 | 两端应用 `C_2`→ACTIVE@v2 | 两端 ACTIVE@v2 | 允许 | `C_1`→`STALE`；终态 ACTIVE@v2 |

#### 时序 2：Service 激活后 Executor 崩溃（`ARCH`）

| 阶段 | 持久化状态 | 重启可见 | 新请求 | 动作 / 终态 |
|---|---|---|---|---|
| T0–T5 | 同时序 1 至提交 `C_2`，min=2 | `C_2` | 拒绝 | — |
| T4.5' | Service 应用 `C_2`→ACTIVE@v2；Executor 崩溃，仍 ACTIVE@v1 | Service v2 / Executor v1 | **拒绝**（`is_serving=false`） | — |
| T6 | Executor 重启：读 `C_2`，本地 v1 `< min=2` 失效，STAGED@v2 存在且可验证 | 两端见 `C_2` | 拒绝 | 向前应用 `C_2`→ACTIVE@v2；终态一致 ACTIVE@v2 |

> 与独立审查时序 B 对比：因提交点先行，`C_2` 已存在且 min=2，**不可能回退到 v1**（v1 < min），恢复方向唯一。这是对独立审查"回滚空间被压缩为零"担忧的正确回应——压缩回滚空间**正是防回滚目标**，而非缺陷；可用性由"STAGED@v2 持久存在"保证。

#### 时序 3：Executor 激活后 Service 崩溃（`ARCH`）

对称于时序 2：Executor 先 ACTIVE@v2，Service 崩溃仍 v1 → `is_serving=false` 拒绝新请求 → Service 重启读 `C_2`，向前应用 → 终态一致 ACTIVE@v2。

#### 时序 4：提交点已落盘，双端都未完成 ACTIVE（`ARCH`）

| 阶段 | 状态 | 新请求 | 恢复 | 终态 |
|---|---|---|---|---|
| 提交 `C_2` 后、应用前崩溃 | min=2，两端 ACTIVE 仍 v1（v1 失效），STAGED@v2 完整 | **拒绝**（`is_serving=false`） | 两端重启读 `C_2`，按 §7.3 重验 STAGED@v2，向前应用 | ACTIVE@v2 |

#### 时序 5：锚点（commit record）持久化失败（`ARCH`）

| 阶段 | 状态 | 新请求 | 恢复 | 终态 |
|---|---|---|---|---|
| 写 `C_2` 原子失败（临时文件+fsync+改名失败） | `C_2` 不存在，min 仍 1，两端 ACTIVE@v1 | **允许**（v1 仍满足 min=1，v2 未提交） | 进入 `RECOVERY_REQUIRED`（检测到激活尝试未完成）；ADMIN 重试提交或撤销 v2 STAGED | 回 v1 稳定态 或 重试成功到 v2 |

> 关键：因提交点是单一原子写，失败即"未提交"，**不产生半推进的 min**，故不会卡死（区别于独立审查假设的"min 独立写入"模型）。Windows 原子性 `UNKNOWN`，须 §12 实测。

#### 时序 6：整机快照恢复（`ARCH`/`UNKNOWN`）

| 阶段 | 状态 | 新请求 | 恢复 | 终态 |
|---|---|---|---|---|
| 快照恢复到提交 `C_2` 前的磁盘 | 信任根/锚点/config 均为旧值（含 `C_1`），min=1 | 本地无法检测 | 若远端/审计有更高 `activation_id` 记录可发现不一致 → `RECOVERY_REQUIRED`；否则本地视为 v1 有效 | **本地不保证新鲜性**；须带外核对或升级 TPM/远程（§6.4） |

#### 时序 7：激活决定被重放（`ARCH`）

| 阶段 | 状态 | 新请求 | 恢复 | 终态 |
|---|---|---|---|---|
| 攻击者重放 `C_2` | `activation_id=2` 已在 committed_records 中 | 拒绝 | 已用 id 拒绝复用（P4）；若绑定 digest 与当前 STAGED 不符，验签/digest 失败 → `RECOVERY_REQUIRED` | 维持当前 ACTIVE，不回退 |

#### 时序 8：新版本清单与旧版本配置混合（`ARCH`）

| 阶段 | 状态 | 新请求 | 恢复 | 终态 |
|---|---|---|---|---|
| STAGED 是 v2 清单，某端配置仍是 v1 | digest 不符（清单 `*_config_digest` 指向 v2） | 拒绝 | VERIFIED 失败 → `RECOVERY_REQUIRED`；不提交、不激活 | 撤销混合 STAGED，重新部署一致 v2 或回 v1 稳定态 |

### 8.3 状态机闭合性结论

八个时序全部给出崩溃前状态、重启可见状态、新请求许可、恢复动作与终态。状态机本身闭合；残余风险集中在两类 `UNKNOWN`：跨进程/跨文件系统状态持久化原子性、以及整机快照回滚（§12 实测与 §2.3 保留边界）。

### 8.4 对独立审查三个时序的覆盖

| 独立审查时序 | 本规范对应 | 收敛结论 |
|---|---|---|
| A 正常升级（需补推进点） | 时序 1 | 提交点即推进点，T5 明确，闭合 |
| B 单边激活后崩溃 | 时序 2 | 提交点先行使恢复方向唯一，"卡死"由前置条件缓解 |
| C 双边升级中途回滚 | 时序 8 + 5 | STAGED/ACTIVE 物理分离 + 原子提交，一端 VERIFY 失败不提交 |

---

## 9. ACL 检查契约（C3：检查对象语义与三层分离）

### 9.1 三层检查必须分离（`ARCH`）

| 层 | 检查内容 | 验证方式 | 不能替代 |
|---|---|---|---|
| L1 DACL 形状检查 | 单对象 DACL ACE 集合/掩码/主体 | 注入 `DaclView` 单测（`TEST`，非 `TEST-RUN`） | 不代表有效访问，不代表父目录链 |
| L2 对象+父目录链有效权限检查 | 文件 DACL + 目录 traverse + 继承 + PROTECTED + reparse | 真实 Windows access 计算（需实测，`UNKNOWN`） | 不代表真实 token 访问结果 |
| L3 真实 Windows 访问测试 | 双账户 token 实际 Read/Write/Deny | §12 实测（`UNKNOWN`） | 前两层都不能替代 L3 |

### 9.2 五个 sid 参数契约（`DESIGN_REQUIRED` / `TODO`）

```
from_config_file(
    path, *,
    service_sid,                     # 语义信任锚点；完整 SID；非 TCB/broad
    allowed_read_sids,               # 含当前 Executor SID；可选含 Service SID
    allowed_write_sids,              # 仅 ADMIN 部署主体；不含 Executor/Service/broad
    forbidden_read_sids=(),          # 其他 Executor + broad；当前未传，须补
    forbidden_write_sids=(),         # Executor 自身 + 其他 Executor + Service + broad
    expected_deny_sids=(),           # 由 forbidden_* 并集构造，排除需读主体
    principal_allowlist,             # 显式构造（见 C3 裁决）
    manifest,                        # ADMIN 签名清单
) -> ExecutorIdentityBinding
```

| 参数 | 权限语义 | 冻结规则 |
|---|---|---|
| `service_sid` | 唯一语义锚点（=清单 `journal_service_sid`） | 必填、完整 SID、非 SYSTEM/Admins/broad；**不再**作为 DACL allow ACE 存在性强制对象 |
| `allowed_read_sids` | 允许 Read ACE 的主体 | 必须含当前 Executor SID；可含 Service SID；SYSTEM/Admins 作为 TCB 另计 |
| `allowed_write_sids` | 允许 Write/FullControl ACE 的主体 | 不得含 Executor/Service/broad；仅 ADMIN 部署主体 |
| `forbidden_read_sids` | 禁止 Read | 其他 Executor + broad；当前实现未传（`SRC`），必须补齐 |
| `forbidden_write_sids` | 禁止 Write | Executor 自身 + 其他 Executor + Service + broad |
| `expected_deny_sids` | 允许出现 DENY ACE 的主体 | 由 `forbidden_*` 并集去重构造；**排除**需读取的 Executor 自身与 Service SID，避免 DENY 抵消 Read；DENY 掩码须覆盖读写 |

### 9.3 C3 裁决：规则 1 检查对象（`DESIGN_REQUIRED`）

独立审查 §8.2 指出：`dacl_problems()` 规则 1（`journal_fileacl.py:274-369`，`SRC`）当前要求"`allowed_sids` 中至少一个 SID 持有非零 allow ACE"，默认 allowlist 为 `allowed_sids + SYSTEM + Admins`。拆分后若把 `service_sid` 保留为规则 1 检查对象，而 Executor 目录未给 Service SID allow ACE，会 fail closed。

**本规范裁决**：
- 规则 1（锚点 allow ACE 存在性）的检查对象改为 **`allowed_read_sids ∪ allowed_write_sids`**（即"目标部署的授权主体集合必须至少有一个持有非零 allow ACE"），`service_sid` 仅作语义绑定（与清单 `journal_service_sid` 一致），**不强制**其持有 DACL allow ACE。
- 规则 2（allow 主体白名单）检查对象改为显式 `principal_allowlist = allowed_read_sids + allowed_write_sids + WELL_KNOWN_ALLOW_SIDS`，不再用默认。
- 规则 4（DENY 掩码）保持：DENY 仅接受 `expected_deny_sids` 且覆盖读写；Executor 自身不得有 DENY ACE。
- 修正 `read_dacl()` 当前丢弃 owner、不查 PROTECTED 的缺陷（`SRC` `journal_fileacl.py:149-252`）：新增 owner ∈ {ADMIN, Administrators, SYSTEM}、文件与目录均 PROTECTED、父目录链与 reparse point 检查（`DESIGN_REQUIRED`/`UNKNOWN`）。

### 9.4 其他 ACE 与对象属性策略（`ARCH`）

| 项 | 策略 |
|---|---|
| 同一 SID 多个 ACE | 合并规则：先合并 DENY（任一 DENY 命中即拒绝对应权限），再合并 ALLOW；DENY 优先于 ALLOW |
| NULL DACL | 当前按 Everyone:GENERIC_ALL 拒绝（`SRC`），保持 fail closed |
| 空 DACL | 无任何 allow ACE → 规则 1 失败 → fail closed |
| 继承 ACE | 要求 PROTECTED；非 PROTECTED 视为继承风险 → fail closed |
| PROTECTED_DACL | 文件与目录均必须 PROTECTED（`DESIGN_REQUIRED`） |
| Owner | 必须 ∈ {ADMIN 部署主体, Administrators, SYSTEM}；否则 fail closed |
| 父目录/子目录 | 校验文件与父目录链 traverse；子目录继承受 PROTECTED 约束 |
| reparse point | 拒绝；计算 realpath 与配置路径比对（`SRC` 当前无 realpath 校验） |
| 删除/重命名/改 DACL/改 owner | Executor 一律无此权限；仅 ADMIN/TCB 具备（权限矩阵见 §12） |

---

## 10. 密钥生命周期（C4：状态维度澄清）

> 承接 R2 §6。四类密钥区分，注意 `journal_service_config.py:198-215` 的 `key_id` 属 Allocation trusted_keys，**不是** Journal 密钥（`SRC`，易错点）。

### 10.1 四类密钥与状态（`ARCH`）

| 密钥 | 用途 | 状态集合 |
|---|---|---|
| 根信任密钥 | 背书/轮换清单签名密钥 | `ACTIVE`/`ROTATING`/`RETIRED`/`REVOKED`/`COMPROMISED`/`UNKNOWN` |
| 部署清单签名密钥 | 签清单 | 同上 |
| Journal Entry 签名密钥 | 签 Journal 条目 | 基线仅单一 `verify_key`（`SRC` `journal.py:221-244`），无状态机制（`TODO`） |
| Executor 相关密钥 | 身份/持有证明（若设计涉及） | 当前设计不涉及独立密钥，`TODO` |

### 10.2 C4 状态维度澄清（禁止混用）

| 维度 | 状态 | 适用对象 | 含义 |
|---|---|---|---|
| 配置版本状态 | `ACTIVE`/`STALE`/`REVOKED` | 配置 commit | 配置是否被当前使用 |
| 密钥状态 | `ACTIVE`/`RETIRED`/`REVOKED`/`COMPROMISED` | 密钥 | 能否签新/验历史 |
| 历史材料状态 | `ARCHIVED` | 历史公钥/状态/序列 | 是否归档供长期验证 |
| 历史证据结论 | `HISTORICALLY_VALID` | 历史 Journal Entry | 当时签名是否合法 |
| 当前执行授权 | `CURRENTLY_AUTHORIZED` | 当前请求 | 现在是否允许执行 |

**硬约束**：`STALE` 只属于配置维度；不得用它表达 `RETIRED`/`REVOKED`/`ARCHIVED`。历史证据合法（`HISTORICALLY_VALID`）不推出当前授权（`CURRENTLY_AUTHORIZED`），反之亦然（§11）。

### 10.3 轮换与泄露分流（`ARCH`）

| 场景 | 流程 | 等级 |
|---|---|---|
| 普通签名密钥轮换 | 加新 key → 签新清单 → 旧 key `RETIRED`（仍可验历史） | `ARCH` |
| 根密钥轮换 | 旧根签名背书新根 → 过渡期双根并存 → 旧根 `RETIRED` | `ARCH` |
| 计划退役 | 新版本全部 ACTIVE 后旧 key 转 `RETIRED` | `ARCH` |
| 签名 key 泄露 | 立即 `REVOKED` → 重签全部清单 → 评估窗口内证据 | `ARCH`/`UNKNOWN` |
| 根密钥泄露 | 不靠旧根背书；ADMIN 物理核验 + 带外安装新根 + 全清单重签 + 审计 | `DESIGN_REQUIRED`/`UNKNOWN` |
| 新 key 安装失败 | 保持旧 key ACTIVE，不切换；`RECOVERY_REQUIRED` | `ARCH` |
| 旧 key 退役但需验历史 | 归档旧公钥/状态（`ARCHIVED`），历史验证用当时 key（属 R-C 载体，`TODO`） | `ARCH` |

**过渡期禁止降级**：`effective_min` + 撤销列表使旧 key 签的旧版本被拒（P5）；撤销状态通过本地撤销状态 + 启动强制刷新传播，进程离线超期 fail closed（`DESIGN_REQUIRED`/`UNKNOWN`）。

### 10.4 最小灾难恢复流程（`ARCH` / `DESIGN_REQUIRED`）

1. 停止新请求（`is_serving=false`，全端 `RECOVERY_REQUIRED`）。
2. 验证恢复介质或离线根（ADMIN 物理核验）。
3. 安装新信任根（更换 `deployment_id`，新 `min_base_version`）。
4. 重新签发双边部署清单。
5. 重新验证两端配置（§7.3 全流程）。
6. 重新提交 commit record 并激活。
7. 保留历史证据验证能力（归档，属 R-C 边界）。

> 步骤 2–3 的带外信任建立、步骤 7 的归档载体在当前代码均 `TODO`；本流程为设计建议，非已实现能力。

---

## 11. 历史 Journal 证据（边界；不推进 R-C）

### 11.1 当前源码事实（基线 `305a7d6`，`SRC`）

- Entry 签名逐条验证：`journal.py:139-143, 520-570` `_verify_entry`，单一 `verify_key`。
- `AuthorityJournal` 仅注入单一 `verify_key`，无 key 历史（`journal.py:221-244`）。
- Entry 字段固定，无 `key_id`/`deployment_id`/`config_version`（`journal.py:108-124`）。
- Service 验签并归属检查：`journal_service.py:306-355`；`JournalClient` 自身不验签（`journal_client.py:66-70, 181-207`）。
- 无历史密钥注册表、无归档机制（`TODO`）。

### 11.2 五项分离规则（`ARCH`）

1. 历史 Entry 当时是否由可信密钥签发 → 按当时 key 状态判定，依赖归档（`DESIGN_REQUIRED`，载体属 R-C）。
2. 当前 Executor 是否有权执行新请求 → 按当前信任根/版本/双边一致/SID 映射 + `is_serving` 判定（`SRC` 提供本地身份比对机制）。
3. 历史 key 退役（`RETIRED`）→ 不影响历史验证。
4. 历史 key 泄露 → 窗口内证据须重估（`UNKNOWN`），不自动追溯否定全部历史。
5. 密钥被撤销（`REVOKED`）→ **不追溯否定**所有历史 Entry；仅影响新请求授权。

**硬约束**：不能仅凭当前 key 状态判定历史签名是否合法，也不能凭历史签名合法推导当前授权有效（`ARCH`）。历史证据长期可验证性所需的最小证据包（原始 Entry+签名+当时公钥/key_id/deployment_id/manifest_digest/密钥状态/序列时间）在当前 Entry 中部分缺失（`TODO`），归档载体属未来 R-C，本规范不推进。

---

## 12. Windows 双账户实测计划（C6：设计但不执行）

> 以下均为**计划**，本轮**未执行**，全部 `UNKNOWN`。证据等级：计划本身 `ARCH`；预期结果 `UNKNOWN`。

### 12.1 主体矩阵

| 主体 | 需验证 |
|---|---|
| Service 账户 | 读 Service 配置/Journal 数据；不可读 Executor 私有项（或仅可选校验） |
| 当前 Executor 账户 | 读 Executor 配置/信任根/锚点；不可写、不可改 DACL/owner |
| 普通用户 | 对所有配置域无读写 |
| 第二 Executor | 不可读当前 Executor 配置（READ 过宽检测） |
| SYSTEM | TCB，FullControl（能力边界确认） |
| Administrators | TCB，FullControl（能力边界确认） |
| 部署管理员（ADMIN） | 写配置/信任根/锚点/清单；安装期 |

### 12.2 测试项（前置环境 / 操作主体 / 操作 / 预期 / 失败行为 / 证据采集）

| # | 对象 | 前置环境 | 操作主体 | 操作 | 预期 | 失败行为 | 证据采集 |
|---|---|---|---|---|---|---|---|
| T-01 | Executor 配置 | 双账户 + PROTECTED DACL | 当前 Executor | 读取 | 允许 | fail closed（加载失败） | 进程日志 + access 结果 |
| T-02 | Executor 配置 | 同上 | 当前 Executor | 写入/删除/重命名 | 拒绝 | 拒绝即正确；若允许则设计失效 | ACL dump + 操作回执 |
| T-03 | Executor 配置 | 同上 | 第二 Executor | 读取 | 拒绝 | READ 过宽 → 设计失效 | ACL dump + access 结果 |
| T-04 | Executor 配置 | 同上 | 普通用户 | 读/写 | 拒绝 | 若允许则失效 | access 结果 |
| T-05 | 信任根/锚点 | Executor 只读 | 当前 Executor | 写/改 DACL/改 owner | 拒绝 | 若允许则防回滚失效 | ACL dump + 操作回执 |
| T-06 | 部署清单 | 签名有效 | 当前 Executor | 读取验签 | 允许且通过 | 验签失败 → fail closed | 验签日志 |
| T-07 | 所有对象 | PROTECTED | Administrators | 取 owner | 允许（TCB） | 确认边界非代码可防 | 操作回执 |
| T-08 | 父目录 | PROTECTED + traverse | 当前 Executor | 遍历/替换子项 | 遍历允许、替换拒绝 | 越权即失效 | 目录 ACL dump |
| T-09 | reparse point | 配置为普通文件 | 普通/Executor | 路径替换为 symlink/junction | 拒绝 | 未拒绝 → 路径欺骗风险 | realpath 比对日志 |
| T-10 | 继承 ACE | 非 PROTECTED 父目录 | 继承验证 | 子对象继承父 DENY | 检出并 fail closed | 未检出 → 形状检查不足 | DACL dump |
| T-11 | DENY/ALLOW 冲突 | Executor 有 Read + DENY | 当前 Executor | 读取 | 若 DENY 覆盖则拒绝（设计禁止此类配置） | 需确保契约排除 | ACL dump |
| T-12 | Named Pipe | 双账户 | Service/Executor/其他 | 多账户隔离调用 | 仅授权 Executor 可调用 | 越权即失效 | pipe 认证日志 |
| T-13 | commit record | 原子落盘 | 激活主体 | 激活中途 kill 进程 | 重启按 §8 时序恢复 | 与预期不符 → 状态机缺陷 | 持久化快照 + 恢复日志 |
| T-14 | 持久化原子性 | Windows 文件系统 | ADMIN | 临时文件+fsync+改名 | 原子（无半写） | 半写 → `RECOVERY_REQUIRED` | 文件状态快照 |
| T-15 | 整机快照 | 快照回滚能力 | ADMIN | 恢复到旧快照 | 本地不可检测（方案 A） | 若声称可检测则错误 | 带外审计对照 |
| T-16 | 版本状态存储 | 同域/独立域对照 | 攻击者模拟 | 同时替换配置+版本状态 | 独立域可检测、同域不可 | 边界确认 | 检测日志 |

### 12.3 环境分级

- **普通 Windows 双账户环境可验证**：T-01–T-04、T-06、T-08–T-11、T-13、T-14。
- **需管理员权限**：T-05（信任根写验证）、T-07（owner/TCB 边界）、T-12（pipe 服务端）。
- **需 TPM/远程服务**：抗整机快照（T-15 的正向检测）、外部单调状态（§6.4 第三/四行）——当前为 `UNKNOWN`/`DESIGN_REQUIRED`。

---

## 13. R-B / R-C 接口边界（只定义边界，不实现）

### 13.1 R-B（Store 归属）

- 需定义：Store 记录 `executor_id`、`Store 所有权`、跨接口联合定位。
- 当前源码：`execution_store.py` 的 `executions` 表无 `executor_id` 归属列（`SRC`）。
- 本规范仅提供接口输入：当前执行授权的 `executor_id` 与 `deployment_id`/`activation_id`（§7.6 `is_serving`），供 R-B 未来绑定。
- **不得**包装成本阶段已完成。

### 13.2 R-C（Receipt V4 与公钥注册）

- 需定义：Receipt V4、`executor_key_id`、`(executor_id, key_id)` 注册表、历史 Journal 密钥归档与长期验证。
- 当前源码：`AuthorityJournal` 单一 `verify_key`（`SRC`），无 V4/注册表（`TODO`）。
- 本规范仅提供接口输入：清单 `signing_key_id`/`root_key_id`、历史证据包字段清单（§11.2），供 R-C 未来实现归档载体。
- **不得**包装成本阶段已完成。

---

## 14. 未决问题与冻结条件

### 14.1 未决问题

| # | 问题 | 等级 |
|---|---|---|
| U1 | 跨进程/跨文件系统状态持久化原子性（Windows） | `UNKNOWN` |
| U2 | 整机快照回滚的本地检测（方案 A 不可） | `UNKNOWN`/`DESIGN_REQUIRED` |
| U3 | 管理员/SYSTEM 失陷后的本地保证（代码层无解） | `ARCH`（保留边界） |
| U4 | 撤销状态向离线 Executor 的传播与超期 fail closed | `DESIGN_REQUIRED`/`UNKNOWN` |
| U5 | 历史证据归档载体（R-C） | `TODO`/边界外 |
| U6 | 生成器账户名→SID 转换缺失（`create_journal_service_config.py:42,87`，`SRC`） | `TODO`（生产装配断点） |
| U7 | `require_production_identity=True` 真实注入点缺失（`PRODUCTION_WIRING_ABSENT`，`SRC`） | `TODO` |

### 14.2 冻结条件（供独立审查裁决）

- **可冻结**：四类对象命名（C1）、清单字段与五标识定义域、信任根字段、锚点派生公式、密钥生命周期、历史证据分离规则、R-B/R-C 边界。
- **需独立设计审查确认**：提交点顺序裁决（C2，本文修订独立审查建议）、激活协议 10 步、`is_serving` 门控（C5）、ACL 规则 1 检查对象（C3）、`STALE` 维度澄清（C4）。
- **必须等待 Windows 实测（不得冻结为实现依据）**：§12 全部 16 项（C6）。
- **不因本规范解除**：H1′/H2 `DESIGN_HOLD`（未解除）、生产装配（未开始）、R-B/R-C（未进入）。

---

## 15. 决策追踪表（C1–C6 关闭情况）

| 编号 | 独立审查条件 | 本规范裁决 | 章节 | 状态 |
|---|---|---|---|---|
| **C1** | 方案编号消歧（配置目录 vs 信任根维度） | 废弃 A/B/C/D，统一四对象名；固定组合 | §2.1/§3–§6 | **已关闭**（`ARCH`） |
| **C2** | `min_config_version` 推进顺序（过早卡死 / 过晚回滚） | 选"提交点先于 ACTIVE"；min 从 commit 派生，消除双步骤窗口；8 时序完整；前置条件缓解卡死 | §6.2/§7.1/§8 | **已关闭**（`ARCH`；原子性 `UNKNOWN`） |
| **C3** | `dacl_problems` 规则 1 检查对象 | 改为 `allowed_read_sids ∪ allowed_write_sids`；`service_sid` 仅语义锚点；三层检查分离 | §9 | **已关闭**（`DESIGN_REQUIRED`；实测 `UNKNOWN`） |
| **C4** | `STALE` 与历史密钥归档区分 | 五维度正交：配置状态/密钥状态/历史材料/历史证据/当前授权 | §7.4/§10.2/§11.2 | **已关闭**（`ARCH`） |
| **C5** | 激活记录绑定双 digest + 激活前重验 + 物理隔离 + 单边不放行 | commit record 绑定双 digest；§7.3 强制重验；STAGED/ACTIVE 物理分离；`is_serving` 门控 | §7.2/§7.3/§7.6 | **已关闭**（`ARCH`；原子性 `UNKNOWN`） |
| **C6** | Windows 双账户实测 | 16 项计划（主体×对象×权限），分普通/管理员/TPM 三级；本轮不执行 | §12 | **计划完成**（结果 `UNKNOWN`） |

---

### 15.1 内部验收自检（任务包 §12）

| 检查项 | 结果 |
|---|---|
| C1–C6 每项明确裁决 | ✅ §15 |
| 方案名称无歧义 | ✅ §2.1 四对象名 |
| 激活决定绑定双摘要 | ✅ §7.2 |
| 单调锚点提交顺序明确 | ✅ §7.1（提交点先于 ACTIVE，附顺序 X/Y 论证） |
| 至少八种故障时序完整 | ✅ §8.2（8 时序，均含崩溃前/重启可见/新请求/恢复/终态） |
| 单边 ACTIVE 不放行 | ✅ §7.6 `is_serving` |
| 快照回滚能力边界明确 | ✅ §8.2 时序 6、§2.3、§6.4 |
| ACL 三层检查不混淆 | ✅ §9.1 |
| STALE 与密钥状态区分 | ✅ §10.2 五维度 |
| Windows 测试覆盖关键权限 | ✅ §12（16 项） |
| R-B/R-C 边界清楚 | ✅ §13 |
| 未实现能力标 `TODO` | ✅ 全文 |
| 不把设计写成已实现 | ✅ 全文 `ARCH`/`DESIGN_REQUIRED`/`TODO` |
| 不把计划测试写成已执行 | ✅ §12 明确"未执行" |
| 每项安全保证标证据等级 | ✅ 全文 `SRC`/`ARCH`/`UNKNOWN`/`TODO` |

---

## 边界声明

- 本轮**未修改**仓库任何文件；未切分支、未提交、未推送、未运行测试或部署脚本；未执行 fetch / update-ref / 修改 refspec；`AUTO_MERGE.lock` 未触碰。
- 新规范仅写在仓库外：`D:\Research\_publish\IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.md`；**未**复制进仓库、未入库。
- 四份输入材料均从既有来源读取（三份报告为 HEAD 已提交版本，审查报告为仓库外文件）；源码基线为 `305a7d6`。
- **最终状态**：`READY_FOR_INDEPENDENT_DESIGN_REVIEW`。本规范可进入独立设计审查；**不**自行宣布正式冻结，**不**解除 H1′/H2 `DESIGN_HOLD`，**不**进入生产装配，**不**进入 R-B/R-C。完成后停止，等待独立审查。
