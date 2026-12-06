# IAM-R-A2 Unified Executor Config Trust — MVP-02-00-R2 密钥记录编码补充

> 本文是 R3.2.7 / R3.2.8 / R3.2.9、MVP-02-00 协议冻结文档及其 R1 摘要语义修订的**定向编码补充**，只解决 MVP-02-02 前置审查发现的三个编码歧义：密钥记录内 `public_key` 的承载编码、时间字段与撤销 epoch 的类型及验证上下文来源、`display_name` 的编码与安全语义。
>
> 本文不重写既有规范，不修改 MVP-02-01 验签核心，不进入 MVP-02-02 实现。本文的所有取值均为**本轮新增的 MVP 裁决**，不是对旧规范已有规定的复述；若旧章节存在不同表述，以本文这三项编码裁决为准，其余字段与语义继续遵循 R3.2.7/8/9 与 MVP-02-00（含 R1）。
>
> 证据标签：`ARCH`（本轮冻结的编码与验证上下文约定）、`SRC`（既有规范字段定义与 `canonical.py` 实现）、`DEPLOY-UNKNOWN`（外部配置文件序列化与生产装配）。

---

## 1. 目的与范围

MVP-02-02 的前置协议核对确认六类嵌套记录的字段名与数量有权威定义，但以下三项无法从冻结材料唯一确定，故以 `HOLD_SCHEMA_UNRESOLVED` 停止：

1. 四类密钥记录内 `public_key` 在 Trust Root canonical JSON 中的承载编码；
2. `not_before` / `expiry` 的底层类型、验证时刻 `t` 的来源，以及 `revocation_epoch` 的比较上下文来源；
3. `WitnessIdentityRecord.display_name` 的编码与安全角色。

本轮只冻结这三项，使 MVP-02-02 不再需要边写代码边决定协议。不扩展动态 Trust Root 更新、根轮换、Activation Revocation 物理帧、整机回滚检测或生产装配。

---

## 2. 权威依据核对结果（`SRC`）

写入前重新核对以下内容，确认本轮裁决未与既有冻结约定冲突：

| 核对项 | 权威来源 | 结论 |
|---|---|---|
| 六类嵌套记录字段名与数量 | R3.2.7 §11.1 / R3.2.8 §11.1、R3.2.9 §11.1 | 已确定：Decider(7)、Actor(7)、Writer(7)、Witness(6)、WitnessIdentity(6)、ExternalWitnessMapEntry(1) |
| `Ed25519 raw 32` 公钥定义 | R3.2.7 §7.5 | 只定义密钥类型，未定义 JSON 承载编码 → 由本轮 §3.1 补充 |
| `key_purpose` 合法值 | R3.2.9 §11.1 / §8.9.6 | 已确定：`decision`、`activation_revocation`、`activation_confirmation`、`writer_frame`、`witness_receipt` |
| 有效期与撤销语义 | R3.2.7 §6.4 / §7.4、R3.2.9 §11.1 | 已确定：`not_before ≤ t ≤ expiry` 闭区间；`revoked == true` 或 epoch ≥ `revocation_epoch` → 拒绝；`time` 未定义底层类型 → 由本轮 §3.2 补充 |
| 映射与引用规则 | R3.2.7 §6.4 / §11.1、R3.2.9 §11.1 | 已确定：`external_witness_map` 单射且命中 `witness_identity`；`witness_keys` 全局唯一；`writer_key_id` 命中 `writer_keys` |
| `display_name` 语义 | R3.2.7 §11.1 | 仅写 `opaque UTF-8` 逻辑身份元数据，未给编码与安全边界 → 由本轮 §3.4 补充 |
| canonical JSON | MVP-02-00 §4.5 / `canonical.py:13` | 复用 `canonical_json_bytes()`（`sort_keys=True`、`separators=(",", ":")`、`ensure_ascii=False`、`allow_nan=False`，UTF-8），不另造规则 |
| `uint64` 语义 | MVP-02-00（R1）§3.7 | 必须 `int` 且排除 `bool`，范围 `0..2^64-1` |
| 摘要与验签 | MVP-02-00（R1）§4.2–4.4、MVP-02-01 `iam_trust_root.py` | 域分离摘要与 Ed25519 验签规则已冻结；本轮不改动，且不新增摘要算法或域常量 |

未发现本轮建议值与上述冻结材料存在明确冲突，故不触发 `HOLD_PROTOCOL_CONFLICT`。

---

## 3. 冻结的编码与验证上下文约定（`ARCH`）

### 3.1 密钥记录 `public_key`

适用于四类密钥记录：`DeciderKeyRecord`、`ActorKeyRecord`、`WriterKeyRecord`、`WitnessKeyRecord`。`WitnessIdentityRecord` 与 `ExternalWitnessMapEntry` 不含 `public_key`，不受本条约束。

- JSON 承载形式为标准 Base64 **字符串**；该字段仍表示 Ed25519 raw public key，不是摘要。
- 验证要求：
  1. 输入必须是 `str`；不接受 `bytes`、`bytearray`、`memoryview`、hex 字符串或任何其他表示。
  2. 用严格 Base64 解码（`canonical.py:47 b64decode(validate=True)` 的既有语义），拒绝非规范 Base64。
  3. 解码结果必须恰好 32 字节。
  4. 将解码结果按标准 Base64 重新编码，必须与输入字符串逐字符相等；不等即拒绝非规范表示。
- 任一条件不满足即 fail closed，不得把该记录当作有效密钥。

> 与 Anchor `root_public_key` 的边界：MVP-02-00 §4.1 规定 Anchor 验证 API 的 `root_public_key` 接受 raw32 `bytes`；本条只约束 Trust Root **内部密钥记录**的 `public_key` JSON 字段。两者是不同对象、不同承载形式，不得互相套用，也不得据此改动 MVP-02-01。

### 3.2 时间字段 `not_before` / `expiry`

适用于含这两个字段的五类记录（Decider / Actor / Writer / Witness / WitnessIdentity）。

- 类型为 UTC Unix timestamp **整数秒**。
- 验证要求：Python 类型必须为 `int`，且排除 `bool`；拒绝 `float`、`str`、`null`、时区字符串及任何隐式时区转换。
- 有效期规则为闭区间：`not_before <= current_time <= expiry`，两端端点均有效；越界拒绝。
- 验证 API 必须由调用方显式提供 `current_time`（Unix timestamp 整数秒，同上类型规则）。验证器不得读取系统时钟、不得从 Trust Root 或记录内部推导时间，也不得把缺失的 `current_time` 当作有效。

### 3.3 撤销 epoch

- `revocation_epoch` 为 `uint64`，沿用 MVP-02-00（R1）§3.7 语义：`int`、排除 `bool`、`0..2^64-1`，拒绝浮点、字符串与超范围值。
- 验证上下文中的 `current_epoch` 同为 `uint64`，必须由调用方显式提供；验证器不得自行推导或读取。
- 撤销规则继续遵循 R3.2.7 §6.4 / R3.2.9 §11.1：

  `revoked == true` 或 `current_epoch >= revocation_epoch` → 拒绝该记录（`revoked` 必须是 `bool`，缺失或类型错误不得解释为“未撤销”）。

- `current_epoch` 与 `current_time` 是两个独立概念，**不得混用**：Unix 时间戳不得当作 epoch 比较，epoch 也不得当作时间比较。撤销优先级与状态机语义仍由 R3.2.9 §8 定义，本轮不改变。

### 3.4 `display_name`

- 仅出现在 `WitnessIdentityRecord`，编码为 JSON string，内容为 UTF-8 文本。
- 不允许 `bytes` 或其他替代类型；canonical 序列化继续复用 `canonical_json_bytes()`。
- 该字段仅为展示元数据，**不参与** key identity、授权、签名、撤销或引用判定；不得通过 `display_name` 建立密钥引用关系或身份匹配。
- 不擅自增加 Unicode 规范化、大小写折叠、trim 或模糊匹配语义；内容按原样承载与序列化。

---

## 4. 对 MVP-02-02 的约束

MVP-02-02 实现密钥记录验证器时必须满足：

1. 验证 API 显式接收 `current_time` 与 `current_epoch` 两个上下文参数，缺一即 fail closed；模块内部不得读取系统时间或推导 epoch。
2. 四类 `public_key` 按 §3.1 严格 Base64 解码、32 字节校验与重编码回验；WitnessIdentity 的 `display_name` 按 §3.4 只做类型与 UTF-8 字符串约束。
3. 有效期与撤销分别按 §3.2 / §3.3 判定；时间与 epoch 不得互换。
4. 字段结构继续按 R3.2.7/8/9 §11.1 的六类记录精确字段名与数量校验，缺字段、多字段、未知字段、类型错误一律 fail closed，不允许静默过滤错误记录后继续验证成功。
5. `key_purpose` 合法值与跨表隔离、跨角色 key ID 唯一性、`writer_key_id` 命中、`witness_keys` 全局唯一、`external_witness_map` 单射等规则沿用 R3.2.7/8/9，本轮不改变。
6. 本轮不新增摘要算法或域常量；`DOMAIN_TRUST_ROOT` 仍为 `b"IAM2-TRUST-ROOT-v1\x00"`（19 字节），MVP-02-01 验签核心保持不变。
7. 本阶段仍不输出 `CONFIG_LAYER_VALID / INVALID / UNKNOWN`，不实现完整恢复状态机或动态 Trust Root 更新。

---

## 5. 一致性检查

| 检查项 | 结论 |
|---|---|
| `public_key` 编码是否与 Anchor raw32 `bytes` 约定冲突 | 不冲突：对象不同，本条仅约束记录内 JSON 字段，Anchor API 输入保持不变 |
| Base64 解码是否复用既有严格语义 | 是：复用 `canonical.py:47 b64decode(validate=True)`，并加重编码回验 |
| 时间字段类型与闭区间是否与既有 Schema 冲突 | 不冲突：既有只写 `time`，本轮给出唯一整数秒约定，端点规则不变 |
| `revocation_epoch` 是否与 MVP-02-00（R1）uint64 语义一致 | 一致：`int`、排除 `bool`、`0..2^64-1` |
| `current_epoch` 与 `current_time` 是否分离 | 是：两个独立上下文参数，不得混用 |
| `display_name` 是否被错误用于身份/授权 | 否：明确限定为展示元数据，不参与任何判定 |
| canonical JSON 是否复用既有实现 | 是：`canonical_json_bytes()`，未另造规则 |
| 是否新增摘要算法或域常量 | 否：无新增，19 字节 `DOMAIN_TRUST_ROOT` 不变 |
| 是否修改 MVP-02-01、既有协议文档或源码 | 否：本轮只新增本文档 |
| 外部配置文件序列化是否写成已实现 | 否：仍为 `DEPLOY-UNKNOWN` 接口边界 |

---

## 6. 未解决与边界

- Anchor 外部 JSON 文件序列化、带外分发渠道与生产装配仍为 `DEPLOY-UNKNOWN`；本轮只冻结验证 API 的编码与上下文约定。
- 本机时区、系统时钟、epoch 分配主体均不因本轮而获得可信性；`current_time` / `current_epoch` 的可信来源属于调用方与部署责任。
- 测试通过只说明实现符合已编码条件，不构成形式化安全证明，也不代表整机回滚已被检测。

---

## 7. 最终状态

`READY_FOR_MVP_02_00_R2_INDEPENDENT_REVIEW`

停止，等待独立审查；不进入 MVP-02-02 实现，不修改 MVP-02-01 验签核心。
