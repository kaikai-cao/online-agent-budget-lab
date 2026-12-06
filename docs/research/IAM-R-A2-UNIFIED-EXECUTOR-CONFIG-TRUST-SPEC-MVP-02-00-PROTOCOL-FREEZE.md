# IAM-R-A2 Unified Executor Config Trust — MVP-02-00 Protocol Value Freeze

> 本文是 R3.2.9、R3.2.10、R3.2.10-R1 的**定向协议值冻结补充**，只解决 MVP-02-01 固定 Bootstrap Root 验证所需字段的取值、类型与编码边界。
>
> 本文不重写既有规范，不创建 R3.2.11 全量文档。若本文与既有章节在上述字段上存在冲突，**以本文的冻结值为准**；其余章节继续遵循 R3.2.9 / R3.2.10 / R3.2.10-R1。
>
> **R1 修订**：本文在原冻结值基础上收紧摘要函数边界（§4.2 / §4.3）并补充 `uint64` 验证语义（§3.7）；不改变已冻结的字段取值、算法套件、版本规则、签名覆盖范围或域常量。
>
> 证据标签：`ARCH`（本轮冻结的协议值）、`SRC`（既有 `src/online_budget/canonical.py` 实现）、`DEPLOY-UNKNOWN`（外部配置文件的序列化与带外分发）。

---

## 1. 目的与适用范围

MVP-02-01 的验签核心需要唯一确定的输入格式。冻结规范给出了域常量、字段集合与计算关系，但没有给出下列字段的具体枚举值、版本接受值和配置对象承载形式。本轮将这些值一次性冻结，避免实现阶段自行创造协议格式。

本轮**只做协议冻结**：

- 不修改 R3.2.9 / R3.2.10 / R3.2.10-R1 原文件；
- 不修改任何源码、测试、依赖或项目配置；
- 不创建 MVP-02-01 实现 worktree；
- 不实现 Trust Root 验证代码；
- 不实现 `TrustRootUpdate`、动态根轮换、整机回滚检测；
- 不输出 `CONFIG_LAYER_VALID/INVALID/UNKNOWN`，该语义仍属 H5-C 阶段一（R3.2.10-R1 §3）。

---

## 2. 冻结值表（`ARCH`）

| 字段 | 所属对象 | 冻结值 / 类型 | 说明 |
|---|---|---|---|
| `bootstrap_version` | `BOOTSTRAP_ANCHOR` 字段 1 | `uint64`，MVP **仅接受 `1`** | 当前唯一八字段 Anchor 格式；其他值 fail closed |
| `schema` | Trust Root 字段 1 | 字符串 `"IAM2-TRUST-ROOT-v1"` | Trust Root 结构版本标识；不是算法协商字段 |
| `algorithm_suite` | Trust Root 字段 6；Anchor `algorithm_suite_expected` 字段 7 | 字符串 `"Ed25519-SHA256-v1"` | MVP 唯一支持套件；未知值 fail closed |
| `min_base` | Trust Root 字段 5 | `uint64` | `trust_root_version >= min_base` 的下界 |
| `trust_root_version` | Trust Root 字段 14 | `uint64` | 与 `min_base` 同类型比较 |
| `root_public_key` | Anchor 字段 3 | Python 验证 API 接受 `bytes`，严格 32 字节 | raw Ed25519 公钥；拒绝 PEM / Base64 / hex 文本 |
| `root_key_digest_expected` | Anchor 字段 4 | Python 验证 API 接受 `bytes`，严格 32 字节 | raw32 |
| `bootstrap_root_digest` | Anchor 字段 5 | Python 验证 API 接受 `bytes`，严格 32 字节 | raw32；MVP 中与当前摘要相等 |
| `current_trust_root_digest` | Anchor 字段 6 | Python 验证 API 接受 `bytes`，严格 32 字节 | raw32；MVP 中与初始摘要相等 |
| Trust Root 摘要字段（至少 `root_key_digest`、`root_cert_digest`） | Trust Root 顶层 | 字符串 `"sha256:" + 64 位小写十六进制` | 文本格式仅用 `is_sha256()` 校验；摘要值按 §4.2 域分离规则计算，禁止用 `digest()` / `public_key_digest()` 替代 |
| `trust_root_signature` | Trust Root 字段 15 | 标准 Base64 字符串；严格解码后**恰好 64 字节** | 复用 `canonical.py` 既有 `b64decode(validate=True)` 规则 |

上述值均为**本轮新增的 MVP 约定**，不是原冻结规范已写明的取值。所有 `uint64` 字段的验证语义统一见 §3.7。

---

## 3. 字段语义

### 3.1 `schema`

`schema` 标识 Trust Root 对象结构版本，取唯一值 `"IAM2-TRUST-ROOT-v1"`。它**不是**密码算法协商字段，不得与 `algorithm_suite` 混用，也不得据此选择验签公钥或算法。历史上 R3.2 §4 中出现的 `"schema": COMMIT_RECORD_SCHEMA` 属于 COMMIT 记录结构标识，与本字段不是同一对象，不构成冲突。

### 3.2 `algorithm_suite`

`algorithm_suite` 固定为 `"Ed25519-SHA256-v1"`，是 MVP 唯一支持的算法套件。Anchor 的 `algorithm_suite_expected` 与 Trust Root 的 `algorithm_suite` 必须逐字节相等；任何未知值一律 fail closed，不引入算法协商、回退或多套件并存。

### 3.3 `bootstrap_version`

`bootstrap_version` 是 Anchor 格式版本，`uint64`，MVP 仅接受 `1`。它不表示 Trust Root 版本，也不参与 `trust_root_version >= min_base` 比较。按 §3.7 排除 `bool`，`bootstrap_version=True` 不得被当作 `1` 接受。

### 3.4 `min_base` 与 `trust_root_version`

`min_base` 是 Trust Root 顶层字段 5，`uint64`；`trust_root_version` 是顶层字段 14，`uint64`。唯一版本比较关系为：

```
trust_root_version >= min_base
```

两者同类型，不存在跨类型比较。`min_base` 的带外建立与信任来源仍为 `DEPLOY-UNKNOWN`（R3.2.1 / R3.2.2）。

### 3.5 `min_trust_root_version` 废止关系

`min_trust_root_version` 是 R3.2.8 七字段 Anchor 与 §11.4 流程中的旧字段。R3.2.9 将 Anchor 收紧为八字段后，该字段已从锚结构中移除，但 R3.2.9 §11.4.3 步骤 8 仍残留对该名称的引用。

本轮裁决：`min_trust_root_version` 标记为 **deprecated**，在 MVP 中**不是**合法 Anchor 字段，也**不得**作为版本比较对象与 `min_base` 混用。任何声称携带该字段的 Anchor 输入均按多余字段拒绝；版本比较统一走 `min_base`。

### 3.6 摘要不能替代验签

R3.2.10 §5.2 的规则继续有效：摘要相等只说明字节一致或不匹配，不能证明持有对应私钥的主体作了授权。固定根验签必须使用 Anchor 中 `root_public_key` 对 `trust_root_signature` 做真实 Ed25519 验证；公钥存在但签名无效同样 fail closed。

### 3.7 `uint64` 验证语义（`ARCH`）

本文所有 `uint64` 字段（`bootstrap_version`、`min_base`、`trust_root_version`、`bootstrap_epoch`）在 Python 验证 API 中必须同时满足：

- 类型必须是整数 `int`，且**排除 `bool`**（Python 中 `bool` 是 `int` 的子类，`True` / `False` 必须拒绝）；
- 数值范围必须满足 `0 <= x <= 2**64 - 1`（含端点）。

任一条件不满足即 fail closed：不得把字符串、浮点数或布尔值隐式转换为整数，也不得对超范围值做截断或取模。

---

## 4. 编码边界

### 4.1 Anchor 验证 API 输入（`bytes`）

`root_public_key` 与三个 Anchor digest 字段在 **Python 验证 API** 层接受 `bytes`，长度严格 32 字节。PEM、Base64 字符串、hex 字符串、bytearray、memoryview 或其他可变长表示一律拒绝。

该约定**只描述验证 API 的输入类型**，不代表 `BOOTSTRAP_ANCHOR` 外部 JSON 配置文件可以或已经直接存储 Python `bytes`。外部文件的序列化格式属于接口边界与后续部署工作，标记 `DEPLOY-UNKNOWN`（见 §4.6）。

### 4.2 Trust Root JSON 摘要字段（文本）与摘要函数边界

Trust Root 作为部署配置对象，其摘要字段文本格式为 `"sha256:" + 64 位小写十六进制`，总长 71 字符。该格式只用 `canonical.py:34 is_sha256()` 校验；拒绝大写 hex、缺失前缀、空白填充或变长编码。`is_sha256()` 只检查文本形态，**不验证摘要值是否正确**。

必须严格区分「文本格式校验」与「摘要值计算」，不得混用 `canonical.py` 的辅助函数：

- `canonical.py:30 digest(value)` 实际计算 `SHA-256(canonical_json_bytes(value))`，是**无域分离**的 canonical JSON 摘要，**不得**用于本协议任何摘要值的计算；
- `canonical.py:76 public_key_digest(key)` 实际计算 `SHA-256(raw_public_key)`，**不含** `DOMAIN_TRUST_ROOT`，**不得**用于 `root_key_digest_expected` 或 Trust Root `root_key_digest` 的计算或比对；
- `canonical.py:34 is_sha256()` 仅用于文本格式校验，格式通过不能替代摘要值比对。

本协议唯一允许的原始摘要计算方式为：

```
hashlib.sha256(DOMAIN_TRUST_ROOT + raw_bytes).digest()
```

其中 `raw_bytes` 为 `root_public_key` raw32 或 `trust_root_bytes`，输出 raw32；需要文本表示时，再把该 raw32 编码为 `sha256:` + 64 位小写 hex（即 `"sha256:" + raw32.hex()`，纯格式化操作）。**禁止**用 `digest()` 或 `public_key_digest()` 替代上述计算。这里 `+` 与 §4.3 的 `‖` 同义，都表示直接前置拼接，不加长度前缀。

### 4.3 摘要比对归一规则

Anchor 摘要为 raw32 `bytes`，Trust Root 摘要字段为 `sha256:<hex>` 字符串，比对前必须归一到同一表示：

1. **公钥摘要**：重算 `SHA-256(DOMAIN_TRUST_ROOT ‖ root_public_key raw32)` 得 raw32；编码为 `sha256:<lowerhex>` 后与 Trust Root `root_key_digest` 逐字节比较，等价于将 Trust Root 字段严格解码为 raw32 后比较。
2. **Trust Root 摘要**：重算 `SHA-256(DOMAIN_TRUST_ROOT ‖ trust_root_bytes)` 得 raw32；直接与 Anchor `bootstrap_root_digest` / `current_trust_root_digest` 的 raw32 逐字节比较。MVP 中这两个 Anchor 摘要必须相等，且都必须等于重算值。
3. 不得用 `root_cert_digest` 替代 `root_key_digest` 比对（R3.2.10 §5.1）。
4. 上述两处重算必须使用 §4.2 固定的 `hashlib.sha256(DOMAIN_TRUST_ROOT + raw_bytes).digest()`；**不得**调用 `digest()` 或 `public_key_digest()` 代替。文本格式校验通过不等于摘要值正确。

`‖` 表示直接前置拼接，不加长度前缀，不引入额外分隔符。

### 4.4 `trust_root_signature` 编码与验签输入

字段 15 为标准 Base64 字符串。验签前用严格 Base64 解码（既有 `canonical.py:47 b64decode(validate=True)`）得到恰好 64 字节；长度不符或解码失败即 fail closed。

验签输入为：

```
DOMAIN_TRUST_ROOT ‖ trust_root_bytes
```

其中 `trust_root_bytes` 只含 Trust Root 顶层字段 1–14。不得把字段 15 本身纳入 canonical 原文（自引用），不得把摘要当作签名 payload。`canonical.py:80 verify_signature()` 的既有输入结构是「签名 base64 + canonical payload」，与本字段的域前置输入不同，MVP-02-01 需显式构造输入后调用 Ed25519 原语，不得直接套用该函数冒充实现。

### 4.5 canonical JSON 与域常量

- canonical JSON 必须复用 `src/online_budget/canonical.py:13 canonical_json_bytes()`：`sort_keys=True`、`separators=(",", ":")`、`ensure_ascii=False`、`allow_nan=False`，UTF-8 编码。不得另造一套 canonical 规则。
- `DOMAIN_TRUST_ROOT` 继续为 `b"IAM2-TRUST-ROOT-v1\x00"`，**19 字节**（R3.2.9 §10.1 / R3.2.8 S41）。版本升级需定义新常量，不原地改字节。

### 4.6 外部 Anchor 文件序列化：接口边界（`DEPLOY-UNKNOWN`）

本轮冻结的是**验证 API 的输入类型**，不是外部 Anchor 文件的磁盘/传输格式。以下内容均不在本阶段范围，不宣称已解决：

- Anchor JSON 文件如何承载 raw32 公钥与摘要（例如是否用 hex/base64 字段再解码）；
- 带外分发渠道的可信性；
- 受保护存放位置与 ACL；
- 安装程序写入与管理员确认流程。

---

## 5. 旧规则废止与继承关系

| 旧规则 / 字段 | 来源 | 本轮处理 | 依据 |
|---|---|---|---|
| `min_trust_root_version` 作为比较对象 | R3.2.8 §11.4、R3.2.9 §11.4.3 步骤 8 | **deprecated**，不得与 `min_base` 混用 | R3.2.9 八字段锚已移除该字段；R3.2.10 §5.2 步骤 5 改用 `min_base` |
| `expected_trust_root_digest` 单概念 | R3.2.8 旧锚字段 | 已废止，由 `bootstrap_root_digest` 与 `current_trust_root_digest` 分离替代 | R3.2.9 §11.4.2 |
| Anchor `root_public_key` 可选 | R3.2.8 旧锚 | 已收紧为 MUST raw32 | R3.2.9 §11.4.1、R3.2.10 §5.1 |
| Anchor 七字段 | R3.2.8 | 已收紧为八字段（新增 `bootstrap_epoch`） | R3.2.9 §11.4.1 |
| `TrustRootUpdate` / 动态根轮换 | R3.2.9 §11.5 | FUTURE WORK，不进入 MVP | R3.2.10 §2.3 / §5.6 |

`bootstrap_epoch` 仍为 Anchor 字段 8（`uint64`），本轮不改变其语义；其进程内单调不代表整机回滚可检测。

---

## 6. 与三份冻结文档的一致性检查

| 检查项 | 结论 |
|---|---|
| `schema` / `algorithm_suite` / `bootstrap_version` 是否只有一个有效取值规则 | 是。三份原文档只给出“枚举 / 标量 / uint64”而未给具体值；本轮各冻结唯一值，无明确冲突 |
| `min_base` 是否为 Trust Root 字段且比较对象一致 | 是。R3.2.9 §11.1 字段 5、R3.2.10 §5.2 步骤 5 均为 `trust_root_version >= min_base`；R3.2.2/3/4 亦记 `min_base` 为 `uint64` |
| 旧 `min_trust_root_version` 是否明确废止 | 是。仅 R3.2.8 / R3.2.9 §11.4.3 残留引用，本轮标记 deprecated 并统一到 `min_base` |
| Anchor `bytes` 与 Trust Root JSON 文本编码是否分开 | 是。§4.1 与 §4.2 分别限定 API 输入与 JSON 字段，未把 Python `bytes` 写成外部文件存储格式 |
| digest 文本格式是否与 `canonical.py` 既有 `sha256:` 规则一致 | 是。§4.2 仅用 `is_sha256()` 校验 71 字符小写 hex 格式；摘要值按域分离规则重算，不用 `digest()` / `public_key_digest()` |
| 域分离摘要计算是否唯一固定 | 是。§4.2 / §4.3 固定 `hashlib.sha256(DOMAIN_TRUST_ROOT + raw_bytes).digest()`，禁止用 `digest()` / `public_key_digest()` 替代 |
| `uint64` 验证语义是否明确 | 是。§3.7 明确 `int` 类型、排除 `bool`、范围 `0..2^64-1` |
| signature 格式是否与 `canonical.py` 既有 Base64 规则一致 | 是。复用 `b64decode(validate=True)`，解码后严格 64 字节 |
| canonical JSON 是否复用既有 `canonical_json_bytes` | 是。§4.5 明确复用，未另造规则 |
| `DOMAIN_TRUST_ROOT` 是否仍为 19 字节 | 是。§4.5 固定 19 字节，不加长度前缀 |
| 外部 Anchor JSON 文件存储格式是否写成已实现 | 否。§4.6 明确标记 `DEPLOY-UNKNOWN` 与接口边界 |

---

## 7. 对 MVP-02-01 的约束

MVP-02-01 必须按本轮冻结值实现，且仅实现固定 Bootstrap Root 的密码学验证核心：

1. 严格检查 Anchor 八字段、无多余字段；三个 digest 与公钥均为 32 字节 `bytes`；`bootstrap_version == 1`。
2. Trust Root 顶层十五字段齐全且无多余字段；`schema`、`algorithm_suite` 取冻结值；`min_base`、`trust_root_version` 为 `uint64`，按 §3.7 语义（排除 `bool`、范围 `0..2^64-1`）验证并满足比较关系。
3. 摘要按 §4.2 / §4.3 的域分离规则重算，只用 `is_sha256()` 做文本格式校验，禁止用 `digest()` / `public_key_digest()` 代替；签名按 §4.4 处理；Ed25519 验签使用 Anchor 固定公钥。
4. 任何公钥替换、签名篡改、摘要不匹配、版本低于下界、未知枚举值一律 fail closed。
5. 不解析 `TrustRootUpdate`，不接受运行期新根公钥，不输出 `CONFIG_LAYER_*`。
6. 测试必须用独立生成的真实 Ed25519 密钥与真实签名，不得 mock 掉验签逻辑。

本轮不规定具体错误消息文本、函数签名或模块内部结构，这些由 MVP-02-01 按仓库风格确定。

---

## 8. 未解决边界与 FUTURE WORK

- `DEPLOY-UNKNOWN`：Anchor 外部文件序列化、带外根公钥分发、受保护存放与 ACL、生产装配。
- `UNKNOWN`：整机快照回滚、管理员恶意替换外部锚；固定根方案不解决这两类问题。
- `FUTURE WORK`：`TrustRootUpdate`、动态根更新链、根密钥轮换、旧根泄露后的恢复机制。
- 全部 Trust Root 密钥表 Schema 与用途/有效期/撤销状态校验留待 MVP-02-02；本轮不提前实现。
- 本文不声称形式化安全证明、生产就绪或已部署。

---

## 9. 最终状态

`READY_FOR_MVP_02_00_R1_INDEPENDENT_REVIEW`

停止，等待独立审查；不进入 MVP-02-01 编码，不实现完整密钥表验证或阶段一装配。
