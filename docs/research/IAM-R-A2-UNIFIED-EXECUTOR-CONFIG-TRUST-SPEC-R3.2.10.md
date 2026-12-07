# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.10

**统一 Executor 配置信任协议规范（R3.2.9 定向修订补充：COMMIT 恢复收口、单 activation 撤销 MVP、固定 Bootstrap Root MVP）**

- **目标状态**：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`
- **文档性质**：R3.2.9 的**定向修订补充**。R3.2.9 与 R3.2.10 共同构成当前设计材料；若二者在本轮三个问题上冲突，以 R3.2.10 的明确修订为准，其余未涉及章节仍以 R3.2.9 为准。
- **本轮范围**：只处理三项阻塞问题：① 恢复分类的 COMMIT 缺失矛盾；② Activation Revocation 收窄为单 activation；③ Trust Root 收窄为固定初始根。
- **明确不做**：不重写 R3.2.9；不修改源码、测试、依赖、既有文档；不运行代码测试；不扩展协议能力；不解除 H1′/H2 `DESIGN_HOLD`；不上调任何安全性质等级。
- **仓库与分支**：`kaikai-cao/online-agent-budget-lab` / `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`。
- **固定 BASE**：`1cc120cdb268ac722a5cf43123c743804c313f56`；本文件 commit parent 必须等于该值。
- **R3.2.9 文件**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.9.md`，Blob `6fa886764171b7f3adbe97eb17d3a892c9b00310`，固定不变。
- **历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（下称 `305a7d6`）。本轮已只读核验其可读取，但**未新增源码事实**；§3 的 `SRC` 事实全部继承 R3.2.9。
- **证据等级**：`SRC`（固定基线源码事实）/ `ARCH`（协议设计与逻辑推论）/ `TEST`（测试断言存在）/ `TEST-RUN`（实际运行结果，**本轮无**）/ `UNKNOWN`（缺证据）/ `TODO`（未实现）/ `DEPLOY-UNKNOWN`（生产或外部系统未验证）。

> **边界声明**：本文件是设计收口，不是实现、不是形式化证明、不是审查通过、不是生产部署就绪。`P6-B2 = NOT_ESTABLISHED`、`P6-C = NOT_ESTABLISHED`、`P3 = NOT_ESTABLISHED`、`P3′ = DESIGN_CANDIDATE`、`D-P3 = NOT_ESTABLISHED`、`D-P0-L/D-P0-P` 等级均不变。不声称 exactly-once，不声称整机快照回滚已检测，不声称 actor 级撤销、动态根轮换或旧根泄露恢复已解决。`READY_FOR_R3_2_10_INDEPENDENT_REVIEW` 只表示修订稿已提交供独立审查。

---

## 1. 修订目的与适用范围

### 1.1 三项裁决摘要

| # | R3.2.9 独立审查问题 | R3.2.10 裁决 | 修订位置 |
|---|---|---|---|
| C1 | `FULLY_RESOLVED` 未要求有效 COMMIT，与 §8.6 的“无 COMMIT → S1”矛盾 | 引入 `COMMIT_PRECHECK`，把“有效 COMMIT 存在且通过完整性验证”设为 #21–#24 的硬前置；无 COMMIT 不再进入恢复分类 | §3 |
| C2 | `ALL_FUTURE` 撤销缺 actor 身份字段与绑定关系 | MVP 只支持 `PER_ACTIVATION`；`ALL_FUTURE` 为 `UNSUPPORTED` 且 fail closed，绝不按单 activation 近似 | §4 |
| C3 | 动态 Trust Root 更新链与根轮换超出 MVP | MVP 固定 Bootstrap Root；不实现 `TrustRootUpdate`、动态根轮换与旧根泄露恢复 | §5 |

### 1.2 术语继承与收紧

- `CCJ`、`BEJ`、`IS`、`ES`、`ECLS`、`JointDecision`、`WitnessReceipt`、`ActivationRevocation`、`Trust Root`、`BOOTSTRAP_ANCHOR` 的含义全部继承 R3.2.9 §1.3。
- 本轮新增的唯一判定量是 `COMMIT_PRECHECK`，它是**阶段一证据资格内部的前置判定**，不是新的存储、帧类型或安全性质。
- “有效 COMMIT”在本轮固定为：COMMIT 帧结构完整、帧签名与摘要链通过、R3.2.4 §4.2 阶段 1–7 全过、JointDecision 绑定通过、在当前已验证前缀内唯一命中且引用一致。`commit_marker` 仍只是结构终止标记，不构成原子或持久性证明。R5.1.8.2 补充：单帧密码学/身份有效性、全局结构、历史锚点和当前最终有效性是四个不同判断；“有效 COMMIT”不得脱离 Stage B/C/E/F 的时间边界单独解释（§4.6）。
- “依赖 COMMIT 的其他记录”指 `WITNESS_ACK`、`SERVING_ADMITTED`、`ACTIVATION_REVOCATION` 中按 `commit_record_digest` 或等价字段引用 COMMIT 的帧；不指 `BEJ`/`IS`/`ES` 中的业务记录。

### 1.3 与 R3.2.9 的关系

- R3.2.9 的 H1 调用顺序、H2 四存储故障模型、H3 双签名核心、H4 JointDecision、H5-A guard 互斥、H6 域常量字节、D-P0 分层继续有效，本轮不重开。
- R3.2.9 §8.5.2 的六值 `RECOVERY_CLASS` 不变；本轮只增加进入它之前的 `COMMIT_PRECHECK`，并收紧 #21–#24 的守卫。
- R3.2.9 §11.5 的 `TrustRootUpdate` 对象与更新链设计保留为 FUTURE WORK，不在 MVP 中启用。

---

## 2. R3.2.9 三项问题及裁决

### 2.1 C1：COMMIT 缺失导致恢复状态矛盾

R3.2.9 §8.5.2 第 4 步只要求“阶段一 VALID、业务完整性 OK、结果层全 RESOLVED、无撤销”，未显式要求存在有效 COMMIT；而 §8.6 第 2 步又规定“无 COMMIT → S1”。因此空 CCJ 在业务存储为空、结果层无 operation 时可能满足第 4 步并被 #21 送到 S2。该矛盾成立。

**裁决**：#21 的必要条件增加 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` 且“有效 COMMIT 已通过完整性验证”。空 CCJ 与“合法但无 COMMIT”在恢复分类之前直接落到 S1，不进入 #21–#25。

### 2.2 C2：撤销 scope 超出已定义主体身份协议

R3.2.9 §8.9.2 将 `revocation_scope = 2` 定义为 `ALL_FUTURE`（该 actor），但协议没有定义 actor 身份字段、actor 到 activation 的 Trust Root 绑定，也没有定义 actor 级签名覆盖。按 `PER_ACTIVATION` 近似处理会把未定义主体塞进单 activation 绑定，属于语义越界。

**裁决**：MVP 只接受 `revocation_scope = 1`（`PER_ACTIVATION`）。`ALL_FUTURE` 与未知枚举一律 fail closed，不进入 S8。

### 2.3 C3：Trust Root 动态更新链超出 MVP

R3.2.9 §11.5 已给出完整更新链设计，但 MVP 原型只需要验证固定初始根。动态更新链会引入额外的状态持久化、分叉裁决和旧根泄露恢复问题。

**裁决**：MVP 固定 `BOOTSTRAP_ANCHOR.root_public_key`，以该公钥验 `trust_root_signature`；不实现 `TrustRootUpdate`，不运行期替换根密钥，不处理根轮换。

---

## 3. COMMIT 与恢复分类修订

### 3.1 `COMMIT_PRECHECK` 定义

该判定在 R3.2.9 §8.5.1 阶段一全部适用检查（含步骤 1–7 与 COMMIT 专属全局检查）完成之后、阶段二分类之前执行。它只读 `CCJ` 与 Trust Root，不读取 `BEJ`/`IS`/`ES`。

R5.1.8 明确三层边界，R5.1.8.1 进一步固定其产生时机，三者不得混用：

| 层级 | 名称 | 产生时机 | 效力 |
|---|---|---|---|
| 1 | `COMMIT_CANDIDATE_SCAN` | Stage A 公共帧解析后 | 只做候选清点；不输出最终有效性；永不作为锚点来源 |
| 2 | `ValidatedCommitAnchor` | Stage D 建立 `ValidatedCommitIndex` 后（即 Stage A–C 全部适用检查通过后） | 某条依赖记录前序前缀内最新且唯一、已完整验证的 COMMIT 锚点；逐帧内部事实 |
| 3 | `COMMIT_PRECHECK` | Stage F，阶段一全部适用检查完成后 | 最终全局判定；用于恢复分类前置守卫 |

**Stage A–F 顺序（R5.1.8.1 固定）**：

- Stage A：公共帧结构、长度、类型、摘要链、prev 链、sequence 连续性与 Writer 外层签名。
- Stage B：`validate_commit_frame` 对每个 COMMIT 做单帧可独立完成的验证，产生暂存 `CommitValidationFact`；此时不得暴露锚点，也不得让依赖记录使用这些事实。
- Stage C：`validate_commit_globals` 完成 COMMIT 专属全局检查（`activation_sequence`/`config_version` 单调、同版本内容冲突、`activation_id` 唯一性等）。
- Stage D：只有 Stage A–C 全部适用检查通过后，才构建 `Prefix-Aware ValidatedCommitIndex`，同时保存单帧事实与逐位置前缀状态。
- Stage E：依赖记录（WITNESS_ACK / SERVING_ADMITTED）按自身 sequence 之前的前缀选择唯一 `ValidatedCommitAnchor` 并完成跨帧绑定；selector 不读取 Receipt 未验签字段。
- Stage F：执行完整日志全局检查与当前状态检查，阶段一全部适用检查完成后输出最终 `COMMIT_PRECHECK`。

WITNESS_ACK 只能引用第 2 层 `ValidatedCommitAnchor`，不需要提前读取第 3 层尚未产生的最终 `COMMIT_PRECHECK`；第 3 层仍必须在阶段一所有适用帧类型、引用、密钥、Trust Root、Bootstrap 与 deployment 检查完成后产生。`ValidatedCommitIndex` / `ValidatedCommitAnchor` 不得对外冒充最终 `VALID_COMMIT_PRESENT`；索引不得早于 Stage C 建立，且不得退化为单一“当前有效”布尔值。

**锚点资格清单（I1.0 D-2 同步）**：`ValidatedCommitAnchor` 只能来自 Stage A–C 全部适用检查通过的 `ValidatedCommitIndex`。下列一律**不得**作为锚点：raw `COMMIT_CANDIDATE_SCAN` 结果、仅结构解析成功的 COMMIT、尚未完成验证的 COMMIT、未来 COMMIT、歧义 anchor、`PREFIX_INVALID` 的 COMMIT。逐帧 anchor 是 WITNESS_ACK 第 6 步的绑定事实，最终 `COMMIT_PRECHECK` 是另一项独立最终判定；**不得**为满足 WITNESS_ACK 验证而构造循环依赖（anchor 选择不得依赖被验证依赖记录自身的未验签字段）。

**R5.1.8.2 时间边界补充**：Stage B 只看 COMMIT 单帧与其适用验证时刻；Stage C 只做 COMMIT 全局结构不变量；Stage E 只看依赖记录 D 之前的前缀；Stage F 才纳入当前 activation revocation、当前 Trust Root 与当前有效期。完整四类定义与 `ValidatedCommitIndex` 内容见 §4.6。

```
COMMIT_PRECHECK ∈ {
  NO_COMMIT_EMPTY,
  NO_COMMIT_NONDEPENDENT,
  VALID_COMMIT_PRESENT,
  MISSING_WITH_DEPENDENTS,
  INVALID_OR_CONFLICT
}
```

| 取值 | 判定条件 | 阶段一输出 | 恢复前处置分类 | 目标状态 | 转换 |
|---|---|---|---|---|---|
| `NO_COMMIT_EMPTY` | CCJ 无任何完整帧，且无 `TAIL_PARTIAL`；无依赖 COMMIT 的记录 | `CONFIG_LAYER_VALID`（空前缀通过；但 `VALID_COMMIT=false`） | `LIFECYCLE_INITIAL` | S1 | 无 #21–#25 |
| `NO_COMMIT_NONDEPENDENT` | 存在结构/签名/Schema 全过的帧，但没有 COMMIT，且没有任何依赖 COMMIT 的帧 | `CONFIG_LAYER_VALID`（`VALID_COMMIT=false`） | `LIFECYCLE_INITIAL` | S1 | 无 #21–#25 |
| `VALID_COMMIT_PRESENT` | 当前已验证前缀内存在唯一有效 COMMIT，§8.5.1 步骤 1–7 全部适用检查通过，且 Stage A–F 全部适用检查完成 | `CONFIG_LAYER_VALID` | 进入 §8.5.2 | 按分类决定 | #21–#24 或 #25 |
| `MISSING_WITH_DEPENDENTS` | 存在依赖 COMMIT 的帧，但其引用的 COMMIT 不在当前已验证前缀内 | `CONFIG_LAYER_INVALID` | `CONFIG_INVALID` | S7 | #25 |
| `INVALID_OR_CONFLICT` | COMMIT 帧损坏/验签失败/摘要链断裂/同 activation 多 COMMIT 不同摘要/引用冲突/影响 COMMIT 的 `TAIL_PARTIAL` | `CONFIG_LAYER_INVALID` | `CONFIG_INVALID` | S7 | #25 |

> `LIFECYCLE_INITIAL` 是**恢复分类之前的生命周期处置**，不是第六值以外的 `RECOVERY_CLASS`。本轮不扩展 `RECOVERY_CLASS` 枚举，也不改变 #21–#25 的互斥集合。空 CCJ 与合法但无 COMMIT 不是“恢复失败”，因此不赋 `RECOVERY_CLASS`，不调用 #21–#25。在当前帧类型集合下，除空前缀外没有与 COMMIT 无关的独立完整帧；`NO_COMMIT_NONDEPENDENT` 是为规则完备性保留的取值，若出现引用 COMMIT 的帧则归入 `MISSING_WITH_DEPENDENTS`。

### 3.2 对 §8.5.2 的定向替换

阶段二原第 4 步替换为：

| 步 | 条件（按顺序求值，命中即停） | 产出 `RECOVERY_CLASS` | 转换 | target |
|---|---|---|---|---|
| 0 | `CONFIG_LAYER_OK ∈ {false, UNKNOWN}`，或 `COMMIT_PRECHECK ∈ {MISSING_WITH_DEPENDENTS, INVALID_OR_CONFLICT}` | `CONFIG_INVALID` | #25 | S7 |
| 1 | `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` ∧ 阶段一 VALID ∧ 存在 R3.2.9 §8.9 且经 R3.2.10 §4 收紧后的可验证撤销证据 | `REVOKED` | #24 | S8 |
| 2 | `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` ∧ 阶段一 VALID ∧ `BUSINESS_INTEGRITY_OK ∈ {false, UNKNOWN}` | `BUSINESS_INVALID` | #23 | S7 |
| 3 | `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` ∧ 阶段一 VALID ∧ 业务完整性 OK ∧ 存在 operation 级不可区分证据 | `OPERATION_UNKNOWN` | #22 | S6 |
| 4 | `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` ∧ 有效 COMMIT 已通过完整性验证 ∧ 阶段一 VALID ∧ 业务完整性 OK ∧ 结果层全 RESOLVED ∧ 无撤销 | `FULLY_RESOLVED` | #21 | S2 |
| 5 | 其余 | `UNCLASSIFIED` | #25 | S7 |

**互斥与完备性**：短路顺序不变；`COMMIT_PRECHECK` 的前两类在阶段二之前已被 `LIFECYCLE_INITIAL` 截走，后两类在第 0 步命中 `CONFIG_INVALID`。`BUSINESS_INTEGRITY_OK=false` 仍在步 2 短路，绝不转为 `OPERATION_UNKNOWN`。`EMPTY_CCJ + NO_COMMIT` 因 `VALID_COMMIT=false` 不满足步 4，且已经在阶段二之前落到 S1，**不可能**进入 `FULLY_RESOLVED` 或 #21。

### 3.3 对 §8.1、§8.4、§8.6、§8.8 的守卫同步

| 位置 | R3.2.10 修订 |
|---|---|
| §8.1 S1 | 定义保持“无有效 COMMIT”；补充：空 CCJ 与合法但无 COMMIT 均属 S1，不属于 S7 |
| §8.1 S2 | 定义保持“存在经完整扫描验证的 COMMIT”；该 COMMIT 必须满足 §1.2 的有效 COMMIT 定义 |
| §8.4 #1 | `COMMIT_VALIDATED` 隐含 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT`；空前缀不满足 |
| §8.4 #2 | 只有损坏/分叉/签名失败/`TAIL_PARTIAL` 才触发；空 CCJ 与合法但无 COMMIT 不触发 |
| §8.4 #3、#7、#10、#13、#17、#20、#24 | 所有进入 S8 的撤销守卫增加 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT`；引用不存在的 COMMIT 走 #25，不进 S8 |
| §8.4 #21 | 增加 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT` 与“有效 COMMIT 完整性验证通过” |
| §8.4 #22、#23 | 增加 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT`；无 COMMIT 不得被归类为业务损坏或结果不确定 |
| §8.4 #25 | 显式包含 `COMMIT_PRECHECK ∈ {MISSING_WITH_DEPENDENTS, INVALID_OR_CONFLICT}` 导致的 `CONFIG_INVALID` |
| §8.6 重启顺序 | 阶段一插入 `COMMIT_PRECHECK`；前两类直接 S1，后两类 S7；只有 `VALID_COMMIT_PRESENT` 才继续撤销、业务与结果层判定 |
| §8.8 真值表 | 追加 §3.4 的七个向量；原十向量继续有效，但向量 7 的“全过”按本轮定义必须含有效 COMMIT |

**无 COMMIT 不等于业务损坏**：`BEJ`/`IS`/`ES` 中出现孤立记录时，不由 `COMMIT_PRECHECK` 判为 `BUSINESS_INVALID`。在 MVP 中没有可派生的当前 activation，孤立业务记录保留为 `UNKNOWN`/`TODO` 人工核查输入，当前生命周期仍为 S1；不得据此自动进入 S6，也不得据此执行 redispatch。

### 3.4 COMMIT 真值向量

输入 `P` = 阶段一结果，`CP` = `COMMIT_PRECHECK`，`R` = 可验证撤销，`B` = `BUSINESS_INTEGRITY_OK`，`E` = `EXECUTION_RESOLVED`。

| 向量 | 场景 | 输入 | 分类/处置 | 目标 | 副作用 |
|---|---|---|---|---|---|
| C-V1 | 空 CCJ，无 COMMIT | `P=VALID`，`CP=NO_COMMIT_EMPTY`，`VALID_COMMIT=false` | `LIFECYCLE_INITIAL` | S1 | 禁止 |
| C-V2 | 有合法帧但无 COMMIT，且无依赖 COMMIT 的帧 | `P=VALID`，`CP=NO_COMMIT_NONDEPENDENT`，`VALID_COMMIT=false` | `LIFECYCLE_INITIAL` | S1 | 禁止 |
| C-V3 | 存在有效 COMMIT，三层全过，无撤销 | `P=VALID`，`CP=VALID_COMMIT_PRESENT`，`B=true`，`E=true`，`R=false` | `FULLY_RESOLVED`（步 4，#21） | S2 | 仅经 S3→S4→S5 门控后准入 |
| C-V4 | 有 SERVING_ADMITTED 但引用的 COMMIT 不存在 | `P=INVALID`，`CP=MISSING_WITH_DEPENDENTS` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V5 | COMMIT 帧签名失败或摘要链断裂 | `P=INVALID`，`CP=INVALID_OR_CONFLICT` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V6 | 同 activation 两个不同摘要的 COMMIT，或撤销引用跨 deployment COMMIT | `P=INVALID`，`CP=INVALID_OR_CONFLICT` | `CONFIG_INVALID`（步 0，#25） | S7 | 禁止 |
| C-V7 | 有效 COMMIT 存在，但 BEJ 完整性失败 | `P=VALID`，`CP=VALID_COMMIT_PRESENT`，`B=false` | `BUSINESS_INVALID`（步 2，#23） | S7 | 禁止 |
| C-V8 | WITNESS_ACK 引用不存在的 COMMIT | `anchor=MISSING` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；不得输出 `VALID_COMMIT_PRESENT` |
| C-V9 | WITNESS_ACK 引用未来 COMMIT | `anchor=FUTURE` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V10 | WITNESS_ACK 引用未通过 COMMIT 专属验证的 candidate | `anchor=UNVALIDATED` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；candidate 不构成锚点 |
| C-V11 | 前序 COMMIT 锚点不唯一或冲突 | `anchor=AMBIGUOUS` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止；不得择一 |
| C-V12 | Receipt 字段 9 ≠ COMMIT `record_digest` | `anchor=VALID`，`field9≠anchor.digest` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V13 | 外层 `confirmed_record_digest` ≠ 内层字段 9 | `mirror mismatch` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V14 | 外层身份或 counter 镜像不一致 | `mirror mismatch` | `CONFIG_LAYER_INVALID` / 最终 `INVALID` → #25 | S7 | 禁止 |
| C-V15 | Witness Trust Root 查询不唯一或未知 | `TRUST_ROOT_AMBIGUOUS/UNKNOWN` | `CONFIG_LAYER_UNKNOWN` → 步 0 fail closed | S7 | 禁止；不得提升为 VALID |
| C-V16 | Witness key 用途/有效期/撤销状态 UNKNOWN | `KEY_STATUS_UNKNOWN` | `CONFIG_LAYER_UNKNOWN` → 步 0 fail closed | S7 | 禁止；不得提升为 VALID |
| C-V17 | COMMIT 单体验证失败（payload/JD 双签/绑定） | `fact=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V18 | COMMIT 全局单调性失败（`activation_sequence`/`config_version` 回退） | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V19 | `activation_id` 冲突（同 activation 多 COMMIT 不同摘要） | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V20 | 相同 `config_version` 内容冲突 | `Stage C=INVALID` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不建立索引 |
| C-V21 | 依赖记录仅命中 raw candidate（未通过 Stage B） | `anchor=UNVALIDATED` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；candidate 不构成锚点 |
| C-V22 | COMMIT 位于依赖记录之后（未来引用） | `anchor=FUTURE` | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止 |
| C-V23 | 前序存在多个合格 COMMIT，但应用 R3.2.4 §18.2 全部规则后仍无法唯一确定锚点 | `anchor=AMBIGUOUS`（仅在该条件成立后） | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不得择一。多个正常前序 COMMIT 且可唯一选出最新锚点时不得判 `AMBIGUOUS` |
| C-V24 | 唯一 COMMIT 通过 Stage B 单体验证但未通过 Stage C 全局检查 | `Stage C=INVALID`，无索引 | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止；不得入索引 |
| C-V25 | COMMIT 全局检查通过但 WITNESS_ACK 绑定失败（字段 9/10/三元组） | `anchor=VALID`，绑定失配 | `CONFIG_LAYER_INVALID` → #25 | S7 | 禁止 |
| C-V26 | 所有阶段一检查完成后才产出最终 `COMMIT_PRECHECK`；此前任何阶段不得输出 | `CP` 仅在 Stage F 出现 | 正常流程 / 无提前输出 | — | 证明最终判定未提前 |

**C-V27–C-V37（R5.1.8.2 新增）**：记号 `Ck` 为已通过 Stage B/C 的 COMMIT，`Wk` 为对 `Ck` 完成九步无状态验证的依赖记录，`RVk` 为有效 `PER_ACTIVATION` 撤销记录；日志序列按书写顺序递增，D 为被检查记录。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 当前/最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V27 | `C1, W1, C2, W2`；D = `W2` | `C2` | ACCEPT | 无撤销时允许 `VALID_COMMIT_PRESENT`，最终状态仍由阶段二决定 | 多个正常前序 COMMIT 不是歧义；`activation_sequence` 更大的 `C2` 唯一适用 |
| C-V28 | `C1, W1, C2, S2_event`；D = `S2_event`，字段绑定 `C2` | `C2` | ACCEPT | 当前配置为 `C2` | `C1` 保留为历史事实但已被后续有效 activation 替代，不作为当前锚点 |
| C-V29 | `W1`；D = `W1` | 无 | REJECT：`COMMIT_ANCHOR_MISSING` | `MISSING_WITH_DEPENDENTS` → S7 | 前序范围没有合格 COMMIT |
| C-V30 | `W1, C1`；D = `W1`，显式引用 `C1.record_digest` | 无 | REJECT：`COMMIT_ANCHOR_FUTURE` | `INVALID_OR_CONFLICT` → S7 | 未来 COMMIT 不得作为锚点 |
| C-V31 | `C1a, C1b, D`；`C1a.activation_sequence == C1b.activation_sequence` 且摘要不同 | 无 | REJECT：`ACTIVATION_SEQ_NOT_MONOTONIC` | `INVALID_OR_CONFLICT` → S7 | Stage C 全局单调性冲突；不得择一，也不降级为普通歧义 |
| C-V32 | `C1a, C1b, D`；同 `activation_id` 不同 `record_digest` | 无 | REJECT：`ACTIVATION_ID_CONFLICT` | `INVALID_OR_CONFLICT` → S7 | 同一 activation 多摘要是全局冲突，不建立索引 |
| C-V33 | `C1a, C1b, D`；同 `config_version` 但 `config_content_identity` 不同 | 无 | REJECT：`FORK_SAME_VERSION` | `INVALID_OR_CONFLICT` → S7 | 同版本内容冲突是 Stage C 确定性冲突 |
| C-V34 | `C1a, C1b, D`；两者均被错误写入索引且同等合格、同等最新，无规范可区分规则 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 正常 Stage C 不变量下合法索引不应出现双重同等最新；本向量测试索引损坏 / 内部不变量破坏，不作为正常合法日志的 `AMBIGUOUS` |
| C-V35 | `C1, W1, RV1`；D = `W1` | `C1` | ACCEPT（历史锚点按 `W1` 前缀判断） | 当前 `REVOKED` → S8 | 撤销只影响当前生命周期，不追溯否定 `W1` 的历史绑定 |
| C-V36 | `C1, W1, RV1`；重放 D = `W1` 时使用前缀 `C1, W1`，排除 `RV1` | `C1` | ACCEPT，且不得因 `RV1` 改写为失败 | 当前 `REVOKED` → S8 | 证明后续撤销记录不得倒灌到更早日志前缀 |
| C-V37 | `C1_unknown, W1`；`C1_unknown` 的候选状态 UNKNOWN | 无 | REJECT：`CONFIG_LAYER_UNKNOWN` 对应锚点不可确定 | `UNKNOWN` → #25 fail closed → S7 | 状态未知不得提升为合格锚点，也不得归入 `AMBIGUOUS` |

**C-V38–C-V45（R5.1.8.3 新增）**：沿用 C-V27–C-V37 记号；`C2(conflicting)` 表示在自身位置违反 Stage C 前缀全局不变量的 COMMIT；selector 输入仅记为 `(index, D.sequence)`。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 当前/最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V38 | `C1, W1, C2(conflicting)`；D = `W1` | `C1` | ACCEPT（历史前缀 `C1, W1`） | 完整日志 REJECT | 后续冲突 COMMIT 不反向污染 `W1` 历史前缀；最终状态仍拒绝 |
| C-V39 | `C1, C2(conflicting), W1`；D = `W1` | 无 | REJECT：按冲突类型对应 `ACTIVATION_SEQ_NOT_MONOTONIC` / `FORK_SAME_VERSION` / `ACTIVATION_ID_CONFLICT` | `INVALID_OR_CONFLICT` → S7 | `W1` 不得使用冲突前缀之后的无效锚点 |
| C-V40 | `C1, W1`；selector 输入仅 `(index, W1.sequence)` | `C1` | ACCEPT | 无撤销时允许 `VALID_COMMIT_PRESENT` | 证明 selector 不依赖 Receipt 未验签字段 |
| C-V41 | `C1, W1, C2`；Receipt field 9 指向 `C2` 但内层签名无效 | `C1` | REJECT：`WITNESS_SIGNATURE_INVALID` | `INVALID_OR_CONFLICT` → S7 | Trust Root / 内层验签阶段失败；不得通过未验签 field 9 改选 `C2` |
| C-V42 | `W1, C2(future)`；D = `W1`，selector 输入含未来 COMMIT | 无（`C2` 被排除） | REJECT：`COMMIT_ANCHOR_MISSING`；显式引用未来 digest 时为 `COMMIT_ANCHOR_FUTURE` | `INVALID_OR_CONFLICT` → S7 | 未来 COMMIT 不参与历史锚点选择 |
| C-V43 | `C1, W1, C2(conflicting)`；D = `W1` 与完整日志分别检查 | `C1` | 历史事实保留 ACCEPT | 完整日志 REJECT | 历史事实不等于最终恢复成功 |
| C-V44 | selector 发现索引包含未通过前缀检查的 COMMIT | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 内部索引不变量破坏，fail closed |
| C-V45 | C-V34 的双重同等最新锚点来自索引损坏 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 不作为正常合法日志下的 `AMBIGUOUS` |

**C-V46–C-V52（R5.1.8.4 新增）**：`Ck(invalid single-frame)` 表示 COMMIT 单帧验证返回 `INVALID` outcome（`VALID` / `INVALID` / `UNKNOWN` 三值模型）；窗口前缀只含 `sequence < D.sequence` 的 COMMIT。C-V34/C-V45 与本段索引不变量向量同分类 `INTERNAL_INDEX_INVARIANT_VIOLATION`。C-V1–C-V45 的编号和原语义保留；其中 C-V11 等旧向量中宽泛的 `AMBIGUOUS` 表述按 R5.1.8.2/R5.1.8.4 收严解释为“索引合法且全部规则穷尽后仍无法唯一确定”，不覆盖本段的索引不变量分类。**R5.1.8.5 只细化 C-V47**：精确断言 selector 返回 `prefix_status = PREFIX_INVALID` + `prefix_error_sources`、Stage E 返回 `COMMIT_PREFIX_INVALID`、不得回退 `C1`、完整日志 REJECT；C-V46、C-V48–C-V52 的编号与原语义不变，C-V1–C-V46 语义不变。`COMMIT_PREFIX_INVALID` 是 R5.1.8.5 新增的最小明确错误码，仅用于前缀确定性失效且不回退的场景。

| 向量 | 最小日志序列 | 预期锚点 | 历史绑定结果 | 完整日志 / 最终结果 | 理由 |
|---|---|---|---|---|---|
| C-V46 | `C1(valid) -> W1(valid) -> C2(invalid single-frame validation)`；D = `W1` | `C1` | ACCEPT（历史前缀 `C1, W1`） | REJECT：`C2` 所在位置及之后 `PREFIX_INVALID`，完整日志 REJECT | 后续 COMMIT 单帧失败不反向污染 W1 历史前缀；历史 ACCEPT 不等于完整日志 ACCEPT |
| C-V47 | `C1(valid) -> C2(invalid single-frame validation) -> W1`；D = `W1` | 无（`C1` 历史事实保留但不得被选为回退锚点） | REJECT：selector 返回 `prefix_status = PREFIX_INVALID` 与 `prefix_error_sources`（源 `C2` sequence + 原始错误码 / 类别）；Stage E 返回 `COMMIT_PREFIX_INVALID`；不得跳过 `C2` 回退到 `C1` 重构造有效前缀 | REJECT | `PREFIX_INVALID must never fall back to an earlier VALID COMMIT`：C1 事实保留、C2 原始 INVALID outcome 保留、W1 依赖前缀为 PREFIX_INVALID、selector 与 Stage E 显式传播且不回退、完整日志拒绝；无效 COMMIT 不得静默删除 |
| C-V48 | `C1(valid) -> W1(valid) -> C2(invalid JD signature)`；D = `W1` | `C1` | ACCEPT，且 `C2` 错误保留 | REJECT；`C2` 错误类别 `JOINT_DECISION_SIGNATURE_INVALID` 与 sequence 保留 | 确定签名错误不得伪装为 UNKNOWN，也不得静默丢弃；完整日志仍拒绝 |
| C-V49 | selector 发现 `INVALID` COMMIT 被错误写入合格锚点集合 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 索引不变量破坏，fail closed；不得误报为普通 `AMBIGUOUS` |
| C-V50 | selector 发现 `PREFIX_INVALID` COMMIT 被错误标记为可选锚点 | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 与 C-V34/C-V45 同分类，索引损坏不得混入合格候选 |
| C-V51 | selector 发现 index entry 与 `CommitPrefixFact` 不一致（或声称通过 Stage C 但缺前缀事实；或一个 prefix 内两个同等最新且均标合格） | 无 | REJECT：`INTERNAL_INDEX_INVARIANT_VIOLATION` | `INVALID_OR_CONFLICT` → S7 | 索引 entry 必须与逐位置前缀事实一致；破坏即 fail closed |
| C-V52 | 合法索引下应用全部选择规则后仍无法唯一确定锚点（防御性 selector 测试） | 无 | `COMMIT_ANCHOR_AMBIGUOUS`（仅在索引自身全部不变量通过后） | `INVALID_OR_CONFLICT` → S7 | 与 C-V34/C-V45 区别：那些是索引损坏，返回 `INTERNAL_INDEX_INVARIANT_VIOLATION`；若协议约束下合法日志不可构造本情形，则本向量仅为防御性 selector 测试，不得放宽协议不变量制造歧义 |

> C-V1 明确满足“`EMPTY_CCJ + NO_COMMIT` 不得分类为 `FULLY_RESOLVED`”。C-V4/C-V5/C-V6 均不是 `BUSINESS_INVALID`，而是配置层 fail closed。C-V7 说明有效 COMMIT 不能掩盖业务损坏。C-V17–C-V26 覆盖 COMMIT 单体/全局检查失败、candidate 误用、未来/歧义锚点、绑定失败与最终判定时机；C-V27–C-V37 覆盖正常多 COMMIT、旧锚点替代、缺失/未来/冲突/未知锚点及撤销时间语义；C-V38–C-V45 覆盖前缀隔离、selector 输入边界、未验签字段误用与内部索引不变量；C-V46–C-V52 覆盖单帧失败隔离、错误来源保留与索引不变量错误分类闭合；均不得提前输出 `VALID_COMMIT_PRESENT`。

---

## 4. Activation Revocation MVP

### 4.1 MVP 边界

- 支持的 scope 只有 `revocation_scope = 1`（`PER_ACTIVATION`）：撤销且仅撤销字段 3/4/5/6/7/8 共同绑定的那一个 activation。
- `revocation_scope = 2`（`ALL_FUTURE`）在本轮标记为 `UNSUPPORTED`。收到时必须 fail closed，**不得**按 `PER_ACTIVATION` 处理，也不得只撤销当前 activation 后继续服务。
- 其他 scope 枚举值为 `REVOCATION_SCOPE_INVALID`，fail closed。
- 不新增 actor 身份字段，不定义 actor 到 activation 的映射，不声称解决 actor 级撤销。

### 4.2 撤销对象绑定与编码

R3.2.9 §8.9.2 的 18 字段 Schema 与字段计数保持不变。其中 `PER_ACTIVATION` 的撤销对象必须绑定：

| 字段 | 名称 | 绑定要求 |
|---|---|---|
| 3 | `deployment_id` | 与 Trust Root `deployment_id` 和被引用 COMMIT 相等 |
| 4 | `activation_id` | 与被引用 COMMIT 相等 |
| 5 | `activation_sequence` | 与被引用 COMMIT 相等 |
| 7 | `commit_record_digest` | 唯一命中当前已验证前缀内的有效 COMMIT |
| 8 | `joint_decision_digest` | 与被引用 COMMIT 的派生摘要相等 |
| 6 | `config_version` | 与被引用 COMMIT 相等，作为附加一致性约束 |
| 11 | `revocation_scope` | MVP 必须为 `1` |

`rv_unsigned_bytes` 继续覆盖字段 1–14（OPTIONAL 字段 16–18 本轮仍不启用），因此上述全部绑定字段与 scope 字段均在决定者签名覆盖内。字段 15 `decision_signature`、字段 16–18 的可选主体确认、Writer 外层 `frame_signature` 的边界均沿用 R3.2.9 §8.9.2–§8.9.3。

### 4.3 签名职责区分（不合并）

| 签名 | 主体 | 覆盖范围 | 职责 |
|---|---|---|---|
| `decision_signature` | Decider，经 `decider_keys` 中用途 `activation_revocation` 查表确定 | `DOMAIN_ACTIVATION_REVOCATION` + `rv_unsigned_bytes` | 授权“撤销该 activation”这一决定 |
| `frame_signature` | CCJ Writer | `DOMAIN_SIGNATURE` + `frame_body_without_signature` | 证明该帧由单一 Writer 原样 append，维持帧链与顺序 |

Writer 签名不替代 Decider 签名；Decider 签名不替代 CCJ 帧链、摘要链与 `COMMIT_PRECHECK = VALID_COMMIT_PRESENT`。二者任一失败都不能进入 S8。

### 4.4 撤销反例与唯一结果

| # | 反例 | 唯一处理结果 | 状态 |
|---|---|---|---|
| R1 | `revocation_scope = 2`（`ALL_FUTURE`），即使决定者签名有效 | `REVOCATION_SCOPE_UNSUPPORTED`，阶段一 Schema/语义验证失败，不按 `PER_ACTIVATION` 近似 | S7，`CONFIG_INVALID` |
| R2 | `revocation_scope = 0` 或 `3+` | `REVOCATION_SCOPE_INVALID`，阶段一失败 | S7，`CONFIG_INVALID` |
| R3 | `activation_id` 或 `activation_sequence` 与被引用 COMMIT 不等 | `REVOCATION_REF_MISMATCH`，引用验证失败 | S7，`CONFIG_INVALID` |
| R4 | `deployment_id` 与 Trust Root 或被引用 COMMIT 不等 | `REVOCATION_DEPLOYMENT_MISMATCH`，引用验证失败 | S7，`CONFIG_INVALID` |
| R5 | `commit_record_digest` 在当前已验证前缀内无命中 | `REVOCATION_COMMIT_MISSING`，`CP=MISSING_WITH_DEPENDENTS` | S7，`CONFIG_INVALID` |
| R6 | 与既有有效撤销记录字段 1–14 完全相同、且同 epoch 的重复帧 | `DUPLICATE_REVOCATION` 幂等忽略；不新增状态转换，已有 S8 结论保持不变 | 不产生新状态 |

> 撤销帧完整写入并通过阶段一、验签、引用与 epoch 裁决后，才允许 `REVOKED` → S8。R1–R5 中“签名有效”不能治愈 scope 或引用错误；R6 是幂等，不是新的撤销决定。

### 4.5 FUTURE WORK：actor 级撤销

后续若要支持 `ALL_FUTURE`，必须同时新增：① 明确的 actor 身份字段及与 `PER_ACTIVATION` 共存的 scope 语义；② Trust Root 中 actor 到 activation 的绑定表与 key purpose；③ `rv_unsigned_bytes` 对新字段的覆盖定义；④ 新旧 scope 冲突与 epoch 裁决。缺少任一项时，`ALL_FUTURE` 继续为 `UNSUPPORTED`。本轮不声称解决 actor 级撤销。

### 4.6 R5.1.8.2 撤销时间语义与 COMMIT_PRECHECK

#### 4.6.1 既有定义与规范缺口

- 既有规范定义 `PER_ACTIVATION` 撤销绑定、决定者签名与 Writer 帧签名职责，定义 `S8 CURRENT_REVOKED` 为当前生命周期内 terminal；但没有显式规定撤销记录从哪个日志 sequence 起生效，也没有规定是否追溯改写更早前缀。
- 既有规范按键用途、有效期、`revoked` / `revocation_epoch` 检查密钥，但没有定义任意历史前缀的密钥状态重建。缺口记为 `HIST-KEY-TIME`，本轮不擅自制定历史密钥时间线。
- **最小候选定义（待确认）**：activation revocation 从撤销记录所在 sequence 起影响当前状态；不追溯改写此前已经成立的单帧签名有效性、历史锚点和依赖绑定事实。该定义与 `S8` 当前生命周期语义相容，但原规范无显式追溯条款，因此标为 `PENDING_NORMATIVE_CONFIRMATION`。

#### 4.6.2 四类判断

| 判断 | 阶段 | 输入 | 输出 | 禁止 |
|---|---|---|---|---|
| COMMIT 单帧密码学与身份有效性 | Stage B | 单帧 COMMIT、`trust_root`、适用验证时刻、部署上下文 | `CommitValidationFact` 或 fail closed | 不读取其他 COMMIT、WITNESS_ACK、SERVING_ADMITTED、activation revocation 或未来日志事件 |
| COMMIT 前缀全局结构约束 | Stage C | 按 COMMIT 顺序排列的全部 `CommitValidationFact` | 有序 `CommitPrefixFact` 与逐位置前缀状态 | 只处理单调性、同版本内容冲突、`activation_id` 唯一性等不变量；不裁决当前撤销；不输出单一全日志布尔值 |
| 历史锚点选择与依赖绑定 | Stage E | D 的 sequence、D 已验签引用字段、前序 `ValidatedCommitIndex` | 唯一 `ValidatedCommitAnchor` 或 fail-closed 原因 | 不读取 D 之后事件；未来 COMMIT、raw candidate、未过 Stage C 的 COMMIT 均不得作为锚点 |
| 当前最终恢复判定 | Stage F / `COMMIT_PRECHECK` | 完整已验证前缀、当前 Trust Root、当前 activation revocation、当前有效期 | 最终 `COMMIT_PRECHECK` 与恢复分类前置结论 | 不把历史锚点有效等同当前有效；不因当前撤销改写历史事实；`VALID_COMMIT_PRESENT` 只能在全部适用检查后产生 |

#### 4.6.3 COMMIT_PRECHECK 与索引时间边界

`ValidatedCommitIndex` 保存 Stage B 单帧事实、Stage C 全局检查结果，以及用于历史前缀选择的 `sequence` / `activation_sequence` / `config_version` / `config_content_identity` / `activation_id`；它不得简化为“当前有效”布尔值，也不得让未来撤销倒灌到过去前缀。

Stage E 历史查询只用 `sequence < D.sequence` 的合格 COMMIT；Stage F 当前查询用完整前缀和当前状态。前序锚点选择算法以 R3.2.4 §18.2 为准：前序边界 → 合格候选 → activation/configuration 语义排序 → 旧 COMMIT 替代处理 → 冲突码优先 → `AMBIGUOUS` 仅用于应用全部规则后仍无法唯一确定。多个正常前序 COMMIT 不是歧义。

恢复分类中，当前可信撤销仍按 §3.2 步 1 进入 `REVOKED` → #24 → S8；该结论只关闭当前生命周期，不改变历史 Witness 绑定或 COMMIT 单帧签名事实。`VALID_COMMIT_PRESENT` 仍只能在 Stage F、且阶段一全部适用检查完成后产生。

### 4.7 R5.1.8.3 历史前缀隔离、selector 边界与 C-V34

> 本节与 R3.2.4 §18.3、R3.2.6 §17.3、R3.2.10-R1 §4.2 共同定义最终验证契约。R5.1.8.2 的撤销时间语义、C-V23 与 `HIST-KEY-TIME` 缺口不变。

#### 4.7.1 历史前缀有效性与完整日志有效性

| 判断 | 范围 | 输入 | 输出 | 禁止 |
|---|---|---|---|---|
| Historical Prefix Validity | `P(D) = { frame \| frame.sequence < D.sequence }` | 截至 D 之前位置的 `CommitValidationFact` 与逐位置前缀状态 | 该前缀是否成立、是否存在唯一合格锚点 | 不读取 D 及之后的 COMMIT / 撤销 / 新 activation |
| Complete Log Validity | 完整恢复日志 | 全部 `CommitPrefixFact`、当前 Trust Root、当前状态 | 完整日志最终状态与最终 `COMMIT_PRECHECK` 前置结论 | 不得用早期前缀 ACCEPT 跳过最终检查 |

`C1 -> W1 -> C2(conflicting)` 可以是 `W1 historical prefix = ACCEPT` 且 `complete log = REJECT`；`C1 -> C2(conflicting) -> W1` 则不得为 W1 选择冲突发生之后的无效锚点。

#### 4.7.2 `COMMIT_PRECHECK` 与 Prefix-Aware Index 边界

`ValidatedCommitIndex` 升级为 Prefix-Aware Index：保存 Stage B 单帧事实、Stage C 逐位置前缀状态与用于历史选择的 sequence/activation/configuration 事实；不保存单一 `current_valid: bool`。`select_validated_commit_anchor(index, dependency_sequence)` 只读取 `sequence < dependency_sequence` 且该位置前缀状态合格的 COMMIT。

Selector 不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity；不得因为字段 9 指向某个 COMMIT 就反向挑选该 COMMIT。候选预选不是绑定、不是接受判定；Trust Root 与 Witness 内层验签仍按 DEC03 九步执行，最终 `COMMIT_PRECHECK` 未通过时不得提升候选锚点。

#### 4.7.3 C-V34 重分类

C-V34 从“正常合法日志下的普通 `AMBIGUOUS`”重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`。它测试索引构建错误、内部状态损坏，或不满足 Stage C 前置条件的记录被错误写入索引后 selector 的 fail-closed 行为。`AMBIGUOUS` 分类保留：只有所有适用候选规则执行后仍无法唯一确定锚点才允许使用；在现有 Stage C 全局不变量下，合法日志输入下该情形的可达性受严格限制，不得为制造测试案例放宽 activation/config 规则。C-V45 使用同一错误分类，二者一致。

#### 4.7.4 R5.1.8.4 单帧失败隔离与错误分类闭合

Stage B 以 `CommitValidationOutcome`（`VALID` / `INVALID` / `UNKNOWN`）承载单帧结果：确定错误持有错误码与源 sequence，不抛全局异常；INVALID COMMIT 不作为锚点候选，也不因后续失败丢弃此前缀事实。Stage C 按位置传播：`PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 单调不改善，错误来源保留源 sequence 与原始错误类别，后续 VALID COMMIT 不得清除既有前缀错误。Stage D 索引 entry 同时保存 outcome、sequence、前缀状态、错误来源与候选资格，INVALID / UNKNOWN / PREFIX_INVALID / PREFIX_UNKNOWN 条目保留但不得进入合格候选集合。

Stage E 只读 D 之前的前缀；Stage F 独立检查完整日志，只要存在适用的 INVALID COMMIT 即 REJECT。`C1(valid) -> W1(valid) -> C2(invalid)` 的历史结果为 `W1` ACCEPT、完整日志 REJECT；`C1(valid) -> C2(invalid) -> W1` 的历史绑定与完整日志均 REJECT，且不得跳过 `C2` 重拼有效前缀。

selector 输入边界仍为 `(prefix_aware_index, dependency_sequence)`。它先检查索引内部不变量，破坏时 `INTERNAL_INDEX_INVARIANT_VIOLATION`；只有索引自身全部不变量通过且前缀状态为 `PREFIX_VALID`、应用全部规则后仍无法唯一确定时才返回 `COMMIT_ANCHOR_AMBIGUOUS`。C-V34/C-V45 与 C-V49–C-V51 同分类；C-V52 是合法索引下的防御性 selector 测试，若协议约束下不可构造须如实说明，不得放宽不变量。

#### 4.7.5 R5.1.8.5 `PREFIX_INVALID` selector → Stage E 传播闭合

本轮只闭合 `PREFIX_INVALID` 从 Stage C 前缀事实经 selector 到 Stage E 的显式传递，不重写 Stage A–F，不改变 DEC03 九步顺序。

- **AnchorSelection 返回**：`invariant_violation`、`prefix_status`（`PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN`，来自 D 的历史前缀事实）、`prefix_error_sources`（原始错误码 / 类别 / 源 COMMIT sequence）、`unknown` / `unknown_code`、`status`（`SELECTED` / `MISSING` / `FUTURE` / `AMBIGUOUS`）、`anchor`。
- **冻结优先级**：①索引内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 `INVALID` → `PREFIX_INVALID`；③`UNKNOWN`；④`MISSING`；⑤`FUTURE`；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 `SELECTED`。INVALID 与 UNKNOWN 并存时 `确定性 INVALID > UNKNOWN > VALID`。
- **新增错误码 `COMMIT_PREFIX_INVALID`**：仅当 `prefix_status = PREFIX_INVALID` 且索引内部不变量通过时，Stage E fail closed 并返回该码，携带 `prefix_error_sources`；不得混为 `MISSING` / `AMBIGUOUS` / 普通签名错误；`PREFIX_UNKNOWN` 仍用 `unknown_code` 既有 UNKNOWN fail-closed 错误。
- **不回退**：`PREFIX_INVALID must never fall back to an earlier VALID COMMIT`。C-V47 精确断言 W1 的 `prefix_status = PREFIX_INVALID`、Stage E `COMMIT_PREFIX_INVALID`、源 `C2` 错误保留、不回退 `C1`、完整日志 REJECT。
- **两条路径一致**：WITNESS_ACK 与 SERVING_ADMITTED 共用同一 selector 与错误优先级；`same prefix facts => same selector result => same prefix failure classification`。
- **向量范围**：只细化 C-V47；C-V46、C-V48–C-V52 语义不变；C-V1–C-V46 编号与语义不变。本轮为规范定义，不运行或伪称运行时测试。

---

## 5. 固定 Bootstrap Root MVP

### 5.1 MVP 定义

MVP 只支持一个在部署时固定安装的根公钥：

- `BOOTSTRAP_ANCHOR.root_public_key` 为 MUST，32 字节 raw Ed25519 公钥；PEM、文本编码、可变长表示一律拒绝。
- 该公钥的可信性来自部署配置或带外安装过程，例如签名安装包内嵌、管理员控制台确认、指纹核对。具体渠道仍为 `DEPLOY-UNKNOWN`。
- Trust Root 的 `trust_root_signature` 必须且只能用该固定根公钥验证。
- MVP 中 Trust Root `root_key_digest` 为 MUST，且必须等于由锚公钥重算出的 `root_key_digest_expected`；不得用 `root_cert_digest` 替代该比对。
- MVP 中 `bootstrap_root_digest` 与 `current_trust_root_digest` 必须相等；不存在合法更新链使二者分离。
- 运行期间没有任何主体有权通过 API、CCJ、BEJ 或配置文件热替换根公钥。根公钥变化只能作为新的带外部署与新的 Bootstrap 过程处理，且不在 MVP 内自动接受。

### 5.2 公钥、摘要与签名的计算关系

```
canonical_root_public_key = root_public_key raw32
root_key_digest_expected = SHA-256(DOMAIN_TRUST_ROOT 直接拼接 canonical_root_public_key)

trust_root_bytes = canonical_json_bytes(Trust Root 顶层字段 1 至 14)
trust_root_digest = SHA-256(DOMAIN_TRUST_ROOT 直接拼接 trust_root_bytes)
trust_root_signature = Ed25519(root_sk, DOMAIN_TRUST_ROOT 直接拼接 trust_root_bytes)
```

验证顺序：

1. 检查锚 `bootstrap_version`、`deployment_id_expected`、`algorithm_suite_expected` 合法且匹配；
2. 重算 `root_key_digest_expected`，与锚字段 4 及 Trust Root `root_key_digest` 比对；
3. 用锚 `root_public_key` 验 `trust_root_signature`；
4. 重算 `trust_root_digest`，与 `bootstrap_root_digest` 和 `current_trust_root_digest` 比对；MVP 两者必须相等；
5. 检查 `trust_root_version ≥ min_base`、所有 key_id 用途/有效期/撤销状态；
6. 全过才加载该 Trust Root；任一步失败 fail closed。

摘要不能替代验签：摘要相等只说明字节一致或不匹配，不能证明持有对应私钥的主体作了授权；公钥存在但签名无效同样 fail closed。

### 5.3 普通配置变化与根密钥变化

- 普通运行期业务配置（不在 Trust Root 顶层签名字段内）可按其自身既有路径变化，但该路径不在本 MVP 授权范围内，且不得改变 Bootstrap Anchor、`root_public_key` 或根摘要。
- 若某配置字段位于 Trust Root 顶层 1–14，其变更在 R3.2.9 中属于 Trust Root 对象更新；MVP 不实现该更新路径，须重新带外 Bootstrap。
- 根密钥变化是比普通配置变化更强的操作：MVP 中没有运行期授权路径；任何声称的新根公钥或 `TrustRootUpdate` 都拒绝。

### 5.4 Bootstrap Root 反例与唯一结果

| # | 反例 | 唯一处理结果 | 状态 |
|---|---|---|---|
| B1 | 锚只有 `root_key_digest_expected`，无可取得的 `root_public_key` | `BOOTSTRAP_ANCHOR_INVALID`，无法验签 | 拒绝 Boot，S7 |
| B2 | `root_public_key` 不是 32 字节 raw Ed25519 公钥 | `BOOTSTRAP_ANCHOR_INVALID` | 拒绝 Boot，S7 |
| B3 | 重算公钥摘要与锚字段 4 或 Trust Root `root_key_digest` 不等 | `ROOT_KEY_DIGEST_MISMATCH` | 拒绝 Boot，S7 |
| B4 | `trust_root_signature` 用固定根公钥验签失败 | `TRUST_ROOT_SIGNATURE_INVALID` | 拒绝 Boot，S7 |
| B5 | `trust_root_digest` 与 `bootstrap_root_digest` 或 `current_trust_root_digest` 不等，或 MVP 中两者互不相等 | `TRUST_ROOT_DIGEST_MISMATCH` | 拒绝 Boot，S7 |
| B6 | 运行期出现新的 `root_public_key`，或以 `TrustRootUpdate` 形式声称更换根密钥 | `RUNTIME_ROOT_REPLACEMENT_UNSUPPORTED`；保持当前固定根，不解析更新链 | 拒绝变更，S7 |

### 5.5 六个必答问题

| 问题 | 唯一答案 |
|---|---|
| 第一次启动使用哪个公钥？ | `BOOTSTRAP_ANCHOR.root_public_key`，且必须是 32 字节 raw Ed25519 公钥 |
| 该公钥如何获得可信性？ | 由部署配置或带外安装过程提供；渠道本身 `DEPLOY-UNKNOWN`，不由 Trust Root 自证 |
| 如何验证 Trust Root？ | 重算 canonical bytes 与摘要，用锚固定公钥验 `trust_root_signature`，并比对 deployment、算法、版本与摘要 |
| 如何发现公钥和 digest 不匹配？ | 重算 `SHA-256(DOMAIN_TRUST_ROOT 拼接 root_public_key raw32)`，与锚字段 4 和 Trust Root `root_key_digest` 逐字节比对 |
| 运行期间谁有权替换根公钥？ | 没有任何运行期主体有此权限；只能重新带外部署新锚并重启，且该路径不属于 MVP |
| 根密钥发生变化时 MVP 如何处理？ | fail closed；拒绝新根、`TrustRootUpdate` 与版本回退，不自动回旧根，不宣称旧根泄露恢复已解决 |

### 5.6 固定根的边界

固定 Bootstrap Root 只闭合“第一个信任材料从何而来、如何验签”的 MVP 问题。它**不能**解决：

- 整机快照回滚到旧 Trust Root 或旧锚：没有独立外部单调源，`TR-ROLL` 与 `D-P3` 仍为 `NOT_ESTABLISHED`；
- 管理员恶意替换外部锚或其带外分发渠道：若新锚及其签名链自洽，本机无法仅靠固定根方案识别恶意替换，`DEPLOY-UNKNOWN`；
- 根密钥泄露后的安全恢复：属于 FUTURE WORK，本轮不实现。

`TrustRootUpdate`、动态根轮换、旧根泄露后的带外撤销/预置新锚、独立外部单调源，全部继续标记为 FUTURE WORK。

---

## 6. 跨章节一致性

| 章节 | 一致性裁决 |
|---|---|
| §1 能力范围与术语 | 本轮只增加 `COMMIT_PRECHECK` 判定量与三项 MVP 边界；不新增存储、帧类型或运行期角色 |
| §8 恢复分类与撤销 | `FULLY_RESOLVED` 与有效 COMMIT 条件一致；无 COMMIT 不进入 #21–#25；`ALL_FUTURE` 不再是 MVP 支持功能 |
| §9 安全性质 | 全部等级不变；固定根的引入不上调 P3、P3′、P6-B2、P6-C、D-P3、TR-ROLL |
| §11 Bootstrap Root | §11.4 的 MUST `root_public_key` 继续有效；§11.5 更新链整体降级为 FUTURE WORK，MVP 不执行 |
| 威胁模型 | 仍包含整机回滚、管理员替换锚、旧根泄露、伪造撤销、只有摘要无公钥；本轮只明确 MVP 的 fail-closed 处理，不宣称消除威胁 |
| 证据矩阵 | 本轮新增内容均为 `ARCH`；实现为 `TODO`；外部渠道与生产装配为 `DEPLOY-UNKNOWN`；无 `TEST-RUN` |
| FUTURE WORK | actor 级撤销、动态 Trust Root 更新链、根轮换、外部单调锚、独立 Witness 高水位、整机回滚检测继续保留 |
| R5.1.8 三层边界 | `COMMIT_CANDIDATE_SCAN` 只清点；`ValidatedCommitAnchor` 是逐帧前序锚点；`COMMIT_PRECHECK` 是阶段一全部适用检查后的最终判定；三者不得混用 |

**不得推导清单（本轮追加）**：

- `EMPTY_CCJ + NO_COMMIT` ⇏ `FULLY_RESOLVED`，也 ⇏ `S2`；
- 无 COMMIT ⇏ 业务损坏；业务存储孤立记录 ⇏ 当前 activation 可执行；
- `PER_ACTIVATION` 撤销签名有效 ⇏ `ALL_FUTURE` 可支持；Decider 签名有效 ⇏ scope 与引用正确；
- 固定根公钥存在 ⇏ 带外分发可信；公钥摘要相等 ⇏ 签名有效；
- `bootstrap_root_digest` 与 `current_trust_root_digest` 相等 ⇏ 整机未回滚；固定根 ⇏ 管理员无法替换外部锚。

---

## 7. MVP 能力边界

| 能力 | MVP 状态 |
|---|---|
| 有效 COMMIT 存在性检查 | 设计闭合；实现 `TODO` |
| 空 CCJ / 合法无 COMMIT → S1 | 设计闭合；实现 `TODO` |
| COMMIT 缺失但有依赖帧 → S7 | 设计闭合；实现 `TODO` |
| `PER_ACTIVATION` 撤销 | 设计闭合；实现 `TODO`/`DEPLOY-UNKNOWN` |
| `ALL_FUTURE` 撤销 | `UNSUPPORTED`，fail closed |
| actor 级撤销 | FUTURE WORK |
| 固定 Bootstrap Root 验签 | 设计闭合；带外渠道 `DEPLOY-UNKNOWN`，实现 `TODO` |
| 动态 Trust Root 更新链 | FUTURE WORK，不进入 MVP |
| 根密钥轮换与旧根泄露恢复 | FUTURE WORK，不进入 MVP |
| 整机快照回滚检测 | `NOT_ESTABLISHED` |
| exactly-once | `NOT_ESTABLISHED` |

---

## 8. FUTURE WORK

1. actor 级撤销：主体身份字段、Trust Root 身份绑定、签名覆盖与 scope 冲突裁决。
2. Trust Root 动态更新：对象持久化、线性链、原子切换、重启后单调。
3. 根密钥轮换：含旧根泄露时的带外新锚流程；本轮不实现、不声称安全恢复。
4. 外部单调锚或 Witness 高水位，用于整机回滚检测；`D-P3`/`TR-ROLL` 保持 `NOT_ESTABLISHED`。
5. `CCJ` Writer、fencing、flush/FUA、读回校验与阶段一/阶段二实际代码装配。
6. 外部业务系统查询、幂等与人工受控恢复；`P6-B3`/`P6-C` 不因此升级。

---

## 9. 验收向量汇总

| 类别 | 数量 | 位置 | 结果 |
|---|---:|---|---|
| COMMIT 真值向量 | 52 | §3.4 | C-V1–C-V7 保留；C-V8–C-V16 覆盖 WITNESS_ACK 锚点缺失/未来/未验证/歧义、镜像不一致与 Trust Root/key UNKNOWN；C-V17–C-V26 覆盖 COMMIT 单体/全局检查失败、candidate 误用、未来/歧义锚点、绑定失败与最终判定时机；C-V27–C-V37 覆盖正常多 COMMIT、旧锚点替代、缺失/未来/冲突/未知锚点及撤销时间语义；C-V38–C-V45 覆盖前缀隔离、selector 输入边界、未验签字段误用与内部索引不变量；C-V46–C-V52 覆盖单帧失败隔离、错误来源保留与索引不变量错误分类闭合；除 ACCEPT 正例外均唯一 fail-closed |
| 撤销反例 | 6 | §4.4 | `ALL_FUTURE`、未知 scope、activation_id 不匹配、deployment_id 不匹配、COMMIT 不存在、重复提交 |
| Bootstrap Root 反例 | 6 | §5.4 | 无公钥、公钥格式、摘要不匹配、验签失败、摘要冲突、运行期替换/更新链 |
| 状态守卫 | — | §3.3 | #1/#2/#3/#7/#10/#13/#17/#20/#21–#25/#26 已逐项检查 |
| 签名覆盖 | — | §4.2–§4.3、§5.2 | 绑定字段与 scope 进入内层签名；Writer 外层签名职责独立；根签名由锚公钥验证 |
| 章节引用 | — | §1–§8 | 只修订 R3.2.9 的 §1/§8/§9/§11 与威胁模型、证据矩阵、FUTURE WORK 相关内容 |

---

## 10. 最终状态与自检

- 本轮只新增本文件；未修改 R3.2.9、源码、测试、依赖或任何既有文档。
- `TEST-RUN: NOT RUN`。本轮为纯文档任务，未运行任何代码测试。
- R3.2.9 Blob `6fa886764171b7f3adbe97eb17d3a892c9b00310` 保持不变；唯一新增文件为本文档。
- 历史源码审计基线仍为 `305a7d6`；本轮未新增 `SRC` 事实，未把 `ARCH` 写成 `SRC`，未把 `TEST` 写成 `TEST-RUN`。
- H1′/H2 `DESIGN_HOLD` 未解除；`P6-B2`、`P6-C`、`P3`、`D-P3`、`TR-ROLL` 不上调；不声称 exactly-once 或整机回滚已解决。
- R5.1.8 同步：§3.1 三层边界、§3.4 C-V8–C-V16、§6 交叉一致性均已补齐；WITNESS_ACK 外层物理编码仍 `UNSPECIFIED/BLOCKED`，不启动 type 2 decoder。
- R5.1.8.1 修正：§3.1 固定 Stage A–F；§3.4 追加 C-V17–C-V26；`ValidatedCommitIndex` 仅在 Stage C 后建立；最终 `COMMIT_PRECHECK` 仅在阶段一全部适用检查后产出。
- R5.1.8.4 修正：Stage B 三值 `CommitValidationOutcome` 隔离单帧失败；Stage C 逐位置传播前缀错误；Stage D 索引保存候选资格；Stage E/F 分离历史与完整日志；selector 先检查索引不变量，C-V34/C-V45/C-V49–C-V51 统一 `INTERNAL_INDEX_INVARIANT_VIOLATION`；新增 C-V46–C-V52，C-V1–C-V45 编号与语义保留。
- R5.1.8.5 修正：`AnchorSelection` 显式携带 `prefix_status` / `prefix_error_sources`，selector 冻结七级优先级，Stage E 伪代码加入显式 `PREFIX_INVALID` / `PREFIX_UNKNOWN` 分支，新增 `COMMIT_PREFIX_INVALID` 错误码，C-V47 精确断言不回退 `C1`；WITNESS_ACK / SERVING_ADMITTED 两条路径统一 fail closed；其余向量语义不变。
- **最终状态：`R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`**。停止，等待独立审查；不进入 R3.2.11，不进入 B6-C 或 WITNESS_ACK decoder；不表示 APPROVED。


## 11. R5.1.8 正式规范修订记录

| 项目 | R5.1.8 裁决 |
|---|---|
| 三层边界 | `COMMIT_CANDIDATE_SCAN`（候选清点）→ `ValidatedCommitAnchor`（逐帧前序内部锚点）→ `COMMIT_PRECHECK`（阶段一最终全局判定） |
| 循环依赖 | WITNESS_ACK 用前序唯一锚点完成绑定，不读取尚未产生的最终全局 `COMMIT_PRECHECK`；最终判定仍在阶段一全部适用检查之后 |
| 真值向量 | C-V1–C-V7 含义不变；C-V8–C-V16 覆盖引用不存在/未来/未验证 candidate、锚点歧义、字段 9/外层镜像不一致、Trust Root/key UNKNOWN；C-V17–C-V26 覆盖 COMMIT 单体/全局检查失败、candidate 误用、未来/歧义锚点、绑定失败与最终判定时机；均不输出 `VALID_COMMIT_PRESENT` |
| Stage A–F | A 公共帧 → B 单体验证（`CommitValidationOutcome`，VALID 持有 `CommitValidationFact`，单帧失败不抛全局异常）→ C 消费全部 outcome 做 COMMIT 全局检查 → D `ValidatedCommitIndex` → E 依赖记录（`ValidatedCommitAnchor`，先查索引不变量）→ F 最终 `COMMIT_PRECHECK` 与完整日志检查；索引不得早于 C，最终判定不得早于阶段一全部适用检查 |
| 边界 | 不修改 R3.2.9；不启动 B6-C 或 WITNESS_ACK decoder；不把设计性要求写成已实现或已部署 |
| 状态 | `R5_1_8_5_READY_FOR_INDEPENDENT_REVIEW`；待独立审查，不表示 APPROVED。 |

### 11.1 R5.1.8.2 修正记录

| 项目 | 结论 |
|---|---|
| 修正 A：四类时间语义 | Stage B 单帧密码学/身份有效性；Stage C COMMIT 全局结构；Stage E 前序历史锚点；Stage F 当前最终 `COMMIT_PRECHECK`；四者输入、输出与禁止事项互不混用 |
| 撤销追溯语义 | 原规范未显式定义生效 sequence 与追溯效力；最小候选定义（待确认）为从撤销记录所在 sequence 起影响当前状态，不追溯改写历史签名与历史绑定 |
| 索引时间边界 | `ValidatedCommitIndex` 保存单帧事实、全局检查结果与前缀选择所需 sequence/activation/configuration 事实，不保存“当前有效”单布尔值 |
| 修正 B：C-V23 | 删除“多个前序 COMMIT 即 `AMBIGUOUS`”的宽泛判定；`AMBIGUOUS` 仅用于应用全部规则后仍无法唯一确定锚点 |
| 新增向量 | C-V27–C-V37 与 R3.2.10-R1 同编号、同数量、同预期结果；覆盖正常多 COMMIT、旧锚点替代、缺失/未来/冲突/未知锚点及撤销时间语义 |
| 边界保持 | COMMIT 13 TLV、完整 JD 双签、Receipt v2、DEC03 九步、counter裁决与 WITNESS_ACK 外层 `BLOCKED` 均不变；未进入 B6-C，未运行 runtime tests |

### 11.2 R5.1.8.3 修正记录

| 项目 | 结论 |
|---|---|
| 历史前缀隔离 | Stage C 按 COMMIT 顺序输出逐位置 `CommitPrefixFact`；后续冲突只影响冲突位置及之后的前缀，不反向污染更早历史前缀 |
| 完整日志最终检查 | Stage F 仍执行完整日志全局检查；`Historical Prefix Accepted != Complete Log Accepted` |
| Stage D 索引 | `Prefix-Aware ValidatedCommitIndex` 保存单帧事实与对应前缀状态，不支持单一 `current_valid` 布尔值覆盖历史 |
| Stage E selector | 只输入前缀索引与依赖记录 sequence；不读取 Receipt 字段 9/10、未验签 activation 三元组或 witness identity；返回 `AnchorSelection` 含 `prefix_status` / `prefix_error_sources`，冻结七级优先级，`PREFIX_INVALID` → `COMMIT_PREFIX_INVALID` 且不回退更早 VALID COMMIT |
| 候选预选边界 | 预选不是字段绑定或接受判定；DEC03 九步顺序不变，最终 `COMMIT_PRECHECK` 未通过不得提升候选锚点 |
| C-V34 | 重分类为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`AMBIGUOUS` 保留但合法日志下可达性受 Stage C 不变量严格限制 |
| 新增向量 | C-V38–C-V45 与 R3.2.10-R1 同编号、同数量、同预期结果；C-V1–C-V37 编号与语义保留 |

### 11.3 R5.1.8.4 修正记录

| 项目 | 结论 |
|---|---|
| 固定 parent | `bbe0cff4ad5971768b9928e4601f41625584fa14`；parent tree `26fa344ed0636227158c6730d8910b39de33b3c8` |
| 修正 A：单帧失败隔离 | Stage B 产出 `CommitValidationOutcome`（VALID / INVALID / UNKNOWN）；确定错误不伪装 UNKNOWN，单帧失败不抛全局异常、不丢弃早期事实；INVALID COMMIT 不作锚点候选 |
| Stage C 传播 | 逐位置前缀状态 `PREFIX_VALID` / `PREFIX_INVALID` / `PREFIX_UNKNOWN` 单调不改善；错误来源含源 COMMIT sequence 与原始错误类别；后续 VALID 不清除既有错误；不静默删除无效 COMMIT |
| Stage D 索引 | 保存 outcome、sequence、前缀状态、错误来源与候选资格；仅 VALID + PREFIX_VALID + 满足选择规则才可进入合格候选集合 |
| Stage E / F | 历史前缀与完整日志分离；`C1 -> W1 -> C2(invalid)` 为 W1 ACCEPT、完整日志 REJECT；`C1 -> C2(invalid) -> W1` 为 W1 REJECT、完整日志 REJECT |
| 修正 B：错误分类 | selector 先检查索引内部不变量；C-V34 / C-V45 / C-V49–C-V51 均为 `INTERNAL_INDEX_INVARIANT_VIOLATION`；`COMMIT_ANCHOR_AMBIGUOUS` 仅限索引合法且规则穷尽（C-V52 防御性测试） |
| 新增向量 | C-V46–C-V52 在主定义与 R3.2.10-R1 同编号、同预期；C-V1–C-V45 编号与语义保留 |
| 边界保持 | COMMIT 13 TLV、完整 JD 双签、Receipt v2、DEC03 九步、counter 状态裁决、撤销非追溯候选定义、`HIST-KEY-TIME` 缺口与 WITNESS_ACK 外层 `BLOCKED` 均不变；未进入 B6-C，未运行 runtime tests |
| 边界保持 | R5.1.8.2 撤销时间语义、`HIST-KEY-TIME` 缺口、Receipt v2、COMMIT TLV、JD 双签、counter 状态裁决与 WITNESS_ACK 外层 `BLOCKED` 均不变；未运行 runtime tests |

### 11.4 R5.1.8.5 修正记录

| 项目 | 结论 |
|---|---|
| 固定 parent | `92b69b9b58d8fc28e3b396b5b944ffb2a5b8c163`；parent tree `8cca62b52a1bc097c18e157221a3c984652d2799` |
| 修正范围 | 只闭合 `PREFIX_INVALID` 从 Stage C → selector → Stage E 的显式传播；不重写 Stage A–F，不改变 DEC03 九步顺序，不扩大协议范围 |
| AnchorSelection | 新增 `prefix_status`、`prefix_error_sources`、`invariant_violation`、`unknown` / `unknown_code`、`status`、`anchor`；`prefix_status` 来自历史前缀事实，不由候选集合反推 |
| selector 冻结优先级 | ①索引内部不变量 → `INTERNAL_INDEX_INVARIANT_VIOLATION`；②确定性 INVALID → `PREFIX_INVALID`；③UNKNOWN；④MISSING；⑤FUTURE；⑥合法歧义 → `AMBIGUOUS`；⑦唯一 SELECTED；INVALID > UNKNOWN > VALID |
| 新错误码 | `COMMIT_PREFIX_INVALID`：`prefix_status = PREFIX_INVALID` 且索引合法时 Stage E fail closed，携带 `prefix_error_sources`；不混为 MISSING / AMBIGUOUS / 普通签名错误 |
| Stage E 伪代码 | 显式分支顺序：invariant_violation → PREFIX_INVALID → PREFIX_UNKNOWN → MISSING → FUTURE → AMBIGUOUS → 唯一 anchor |
| 两条路径 | WITNESS_ACK 与 SERVING_ADMITTED 共用同一 selector 与错误优先级：`same prefix facts => same selector result => same prefix failure classification` |
| 向量 | 只细化 C-V47（selector `PREFIX_INVALID` + Stage E `COMMIT_PREFIX_INVALID` + 源错误 + 不回退 C1 + 完整日志 REJECT）；C-V46、C-V48–C-V52 与 C-V1–C-V46 语义不变 |
| 边界保持 | 全部 R5.1.8.4 冻结项不变；未进入 B6-C，未实现 decoder / index，未运行 runtime tests |