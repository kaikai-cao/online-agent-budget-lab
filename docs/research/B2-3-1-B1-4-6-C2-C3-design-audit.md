# B1-4.6-C2-C3 — 可信恢复身份与数据归属设计审计（前置只读）

> 本阶段为**只读设计审计**：以当前 BASE 源码为准，核查恢复请求的身份锚点（R-A2）、ExecutionStore 归属绑定（R-B）、客户端验签信任（R-C）以及三条恢复路径的身份校验，给出可信边界、身份校验矩阵、测试覆盖与设计冻结前置条件。
> 本阶段**不修改**生产代码、测试、协议、Schema、配置；**不运行**任何测试；**不预设**解决方案；**不进入** C2-C3 实现。
> 明确声明：本审计**不**把字段相等、Receipt 验签或 Journal 链完整性视为可信身份绑定。

## 0. 元信息

| 项 | 值 |
| --- | --- |
| BASE SHA | `10529dc0d8ad0fd59bafb76049c663b44a077375` |
| HEAD SHA（报告提交前） | `10529dc0d8ad0fd59bafb76049c663b44a077375` |
| BASE branch | `p2-5-1-c-2-d-r1-historical-allocation-snapshot-content-binding` |
| 工作分支 | `p2-5-1-c-2-c3-design-audit` |
| commit parent | 精确等于 BASE SHA（交付核验） |
| 唯一新增文件 | `docs/research/B2-3-1-B1-4-6-C2-C3-design-audit.md` |
| 起始门禁 | HEAD=BASE、worktree/index clean、远端 BASE SHA 一致、目标分支本地远端均不存在——四项全过 |
| `AUTO_MERGE.lock` | 切换分支时出现既有 0 字节残留告警，按约束仅记录、未触碰 |
| 只读门禁 | 无生产代码/测试/协议/Schema/配置改动；未运行 pytest/Cargo/Rust/Halo2；报告为唯一产出 |

### 0.1 证据等级标记

| 标记 | 含义 |
| --- | --- |
| `SOURCE_CONFIRMED` | 当前 BASE 源码可直接确认（文件+函数+行号） |
| `CONTROL_FLOW_INFERRED` | 由源码控制流推导，未动态复现（本阶段不运行测试） |
| `DESIGN_REQUIRED` | 缺设计决策，需先冻结契约 |
| `DESIGN_HOLD` | 缺可信前提，暂停依赖该机制的实现 |
| `FUTURE_DESIGN_TEST` | 当前无法构造，须先有设计产物 |
| `UNKNOWN` | 源码/证据不足，不猜测 |

### 0.2 承接的上游结论（不丢弃、不推翻）

- C2-A §15.5：R-A1（声明字符串一致）与 R-A2（认证恢复身份）是不同属性；R-A2 仍 `DESIGN_REQUIRED`。
- C2-A §15.7：Journal entry 完整性 / 服务端 Receipt 验签 / 客户端恢复验签是三层不同边界，不能互相替代。
- C2-A §14.5：R-A（操作身份归属）、R-B（本地 Store 归属）、R-C（密钥→身份映射）是三个不同安全属性，不存在"任选其一即完整"。
- C2-B §6 / H1′：所有新建本地 Store 完成记录的恢复写入受身份 HOLD；C2-C1 已实现 fail-closed 四字段核对、C2-C2 已覆盖路径 B 与 replay 的核对。
- C2-D：历史 Allocation Trust Snapshot 的内容完整性已解决，但**不能**替代恢复请求者的身份与归属判定（用户任务包已明确此区别）。
- H1′ 当前状态：`DESIGN_HOLD`；R-A2 / R-B / R-C：`DESIGN_REQUIRED`（本审计复核后维持）。

---

## 1. 本阶段审计文件清单（行号均为当前 BASE 实测）

| 文件 | 关键符号与行号 | 用途 |
| --- | --- | --- |
| `src/online_budget/journal_identity.py` | OS token 身份 `identity_from_pipe_client_pid`(171-208)、`identity_from_impersonated_pipe`(211-243)；`authorize`(302-323)、`authorize_read`(325-333) | 写入授权 vs 读取授权语义 |
| `src/online_budget/journal_ipc.py` | `identity_mode` 默认 `impersonation`(497)、`_provider_for`(526-529)、`serve_one` 身份链 `authenticate`→`authorize_read`→`dispatch`(595-603) | OS 身份从 transport 取得 |
| `src/online_budget/journal_client.py` | `__init__(executor_id)`(37-41)、`for_pipe`(43-48)、`get_entry`(144-157)、`get_entries_from`(181-193) | 客户端 claim 与读取请求参数 |
| `src/online_budget/journal_service.py` | `_append_intent`(154-173)、`_append_result`(175-220，authorize 183 / public_key_for 201 / validate 203-212)、读方法 `authorize_read`(273/285/297/313/327) | 服务端写入授权与读取授权 |
| `src/online_budget/journal_service_config.py` | `os_identity_to_executor_ids: Mapping[str, frozenset[str]]`(55)、`executor_public_keys`(56)、`public_key_for`(234-239)、`allocation_keys_for`(273-290) | OS 映射（多值）与公钥注册表 |
| `src/online_budget/journal_receipt_validator.py` | `validate_result_receipt`(142-229)，`EXECUTOR_ID_MISMATCH`(199-200)、验签(208-221) | Receipt 验签能力边界 |
| `src/online_budget/journal.py` | 签名域(88-95)、`_ENTRY_FIELDS` 含 executor_id(99-111)、`entries_from`(497-518)、`_verify_entry`(537+)、`verify_integrity`(572) | Journal Entry 完整性与签名域 |
| `src/online_budget/journal_idempotency.py` | `find_signed_entry`→`journal._verify_entry`(133-152，验签 149) | 读回时 entry 验签位置 |
| `src/online_budget/execution_store.py` | schema(31-35，无 executor_id)、`write_transaction`(54-76)、`load_full_record`(178-191)、`restore_completed`(193-223) | Store 归属与完成记录 |
| `src/online_budget/journal_backed_executor.py` | `e1c_status` schema(116-122，无 executor_id)、`recover_result_from_entry`(314-367)、`derive_request_identity`(375-396)、`__init__`(663-688)、`_reconcile_existing_record`(694-745)、`_reconcile_recovered_with_store`(747-818)、`_replay_behind`(848-921)、`execute_with_journal`(923-1079) | 恢复控制流三条路径 |
| `tests/test_e1_9_b_identity.py` / `test_e1_9_b_service.py` / `test_e1_9_b_ipc.py` / `test_e1_9_b_receipt.py` | I01-I08、P06/P10、V04/V05/V3-04/05 | 已有身份/验签测试 |
| `tests/test_e1_9_c_integration.py` / `test_e1_9_c_real_gate.py` | W05、B01-B04、AV3 系列、G02 | 已有恢复/replay 测试 |

未扩展审核：H1′ 的具体实现取舍、C3/C4/C5、D11/Halo2/Rust/ZKP/Web——均不在本阶段范围。

---

## 2. 可信验证能力分层（复核 C2-A §15.7，当前 BASE 仍成立）

| 层 | 验证对象 | 当前能力 | 不能证明 |
| --- | --- | --- | --- |
| **L1 Journal Entry 完整性** | entry 签名域（含 `executor_id`，journal.py:99-111），全前缀链、checkpoint | 服务端 `_verify_entry`（journal.py:537+，`self._verify_key`）、`verify_integrity`(572)；`find_signed_entry`/`entries_from` 返回前逐条验签（journal_idempotency.py:149 / journal.py:511） | Receipt 签名者；当前恢复进程身份 |
| **L2 服务端写入授权** | claim + RESULT envelope | `authorize(caller, claimed_exec)`→ INTENT 继承 executor_id（service:193-199）→ `public_key_for(executor_id)`（201）→ 验 Receipt（203-212） | 当前恢复进程身份；**不覆盖读取/恢复路径** |
| **L3 客户端 Receipt 验签** | RESULT envelope 内 receipt | 单一 `_pubkey`（journal_backed_executor.py:679）→ `validate_result_receipt`（validator:142-229）：字段一致性(199-206)+验签(208-221) | 该公钥属于该 executor（无客户端注册表）；当前进程身份 |
| **L4 当前恢复进程身份** | — | `JournalClient.executor_id` 是构造 claim（client:37-41，仅校验非空）；`authorize_read` 只确认 OS 身份在映射表有键、返回 None（identity:325-333） | 唯一 executor 身份 claim（OS 映射为 `frozenset[str]` 多值，service_config:55） |
| **L5 本地 Store 归属** | — | `executions`(execution_store.py:31-35) 与 `e1c_status`(journal_backed_executor.py:116-122) 均无 executor_id 列；构造只校验同库（663-678） | Store 归属哪个 executor |

**关键复核结论（`SOURCE_CONFIRMED`）**：三处"看起来像身份"的机制——L2 服务端写入授权、L3 Receipt 验签、L1 Journal 链完整性——**没有任何一处**把"当前恢复进程"绑定到目标 INTENT 的 executor。恢复身份锚点（R-A2）与 Store 归属（R-B）在源码层面不存在。

---

## 3. 任务 A — R-A2 可信恢复身份锚点

### 3.1 当前恢复请求的 OS 身份从哪里取得

- OS 身份由 **transport 层**取得，绝不来自 request body（`SOURCE_CONFIRMED`）：
  - `journal_ipc.py:526-529` `_provider_for`：`impersonation`（默认，`:497`）→ `HandleIdentityProvider`；`pid_test_only` → `PipeClientPidIdentityProvider`。
  - `journal_identity.py:211-243` `identity_from_impersonated_pipe`：`ImpersonateNamedPipeClient` → `OpenThreadToken` → `GetTokenInformation(TokenUser)` → SID/account，`via="WIN32_NAMED_PIPE_IMPERSONATION"`。
  - `journal_identity.py:171-208` `identity_from_pipe_client_pid`（测试/同进程路径）：`GetNamedPipeClientProcessId` → `OpenProcess` → `OpenProcessToken` → SID，`via="WIN32_PIPE_CLIENT_PID"`。
  - `journal_ipc.py:595-603` 每请求链：`caller = provider.authenticate()` → `self.service._authorizer.authorize_read(caller)` → `dispatch(service, caller, raw)`。
- 结论：服务端**能看到** OS 身份；但客户端恢复请求（`JournalClient.get_entry` 等）本身不携带任何身份字段——身份来自连接管道的 OS 进程，而非请求体。

### 3.2 OS 身份、executor_id、Receipt 公钥之间是否存在可信绑定

| 绑定关系 | 写入侧 | 读取/恢复侧 |
| --- | --- | --- |
| OS 身份 → executor_id | `authorize`(identity:302-323)：OS 身份查 `os_identity_to_executor_ids`（`frozenset[str]`，**多值**）→ claim executor_id 必须在集合内 | `authorize_read`(identity:325-333)：只确认 OS 身份在映射表有键，**返回 None、不返回/不绑定 executor_id、不校验任何 claim** |
| executor_id → Receipt 公钥 | `public_key_for`(service_config:234-239) 固定注册表，写入验签强制查表（service:201，`authorize`:318-322 强制 key lookup） | 客户端恢复**不查表**：单一 `_pubkey`（journal_backed_executor.py:679）用于所有验签（891-895 / 988-992） |
| OS 身份 → 唯一 executor | 否：`frozenset[str]` 允许多值（service_config:55），`authorize` 只验证 claim ∈ allowed，不保证唯一 | 否：`authorize_read` 无 executor 语义 |

结论（`SOURCE_CONFIRMED`）：写入侧建立的是"OS 身份 ↔ claim executor_id（可能多值）↔ 固定公钥"的**授权**绑定；读取/恢复侧只有"OS 身份已知"这一最弱事实。二者不对等。

### 3.3 恢复读取是否能证明当前调用者有权恢复目标 INTENT 对应的 executor

**不能**（`SOURCE_CONFIRMED` + `CONTROL_FLOW_INFERRED`）：
- 三条恢复路径均不调用 `authorize` / `authorize_read` 的 executor 比较，也不读取 `self._client.executor_id`（全文件恢复段无此引用）。
- 路径 B：`recover_result_from_entry(entry=result_entry, ..., executor_public_key=self._pubkey)`（journal_backed_executor.py:988-992）；其中 `intent_executor_id=entry.get("executor_id")`（`:353`）取自 **entry 自身**，由服务端 entry 签名覆盖（可信读取），但仍非"当前进程身份"。
- 幂等命中（`:965-979`）与 replay（`:848-921`）同样无当前进程身份比较。
- 读取接口 `JournalClient.get_entry`（client:144-157）请求参数仅 `operation_id` + `phase`，客户端 `executor_id` 不进入读取请求；服务端 `get_entry`（service:272-282）只做 `authorize_read` + 按 operation_id/phase 取 entry，**不做 ownership 过滤**。

### 3.4 服务端写入时的授权校验能否覆盖客户端恢复读取路径

**不能覆盖**（`SOURCE_CONFIRMED`）：
- `authorize(caller, claimed_exec)` 只在 `_append_intent`(service:162) 与 `_append_result`(service:183) 调用。
- `_append_result` 的强身份链——signed INTENT 的 executor_id（来自 Journal，可信，service:193-199）+ `public_key_for(executor_id)`（201）+ 验 Receipt（203-212）——在恢复侧完全不存在。
- 恢复读取的五类接口（`get_entry`/`get_checkpoint`/`get_head`/`get_entries_from`/`verify_integrity`）全部只走 `authorize_read`，只确认"OS 身份在映射表有键"。
- 因此"写入时授权已实现"**不能推出**"读取/恢复身份已锚定"。

### R-A2 可信边界（`DESIGN_REQUIRED`）

- 已具备：OS 身份的可信传输（transport 层、OS token）；写入侧的 claim 授权；基于 signed INTENT 的 Receipt 验签。
- 缺失：一个可信来源把**当前恢复进程**绑定到**唯一** executor_id，并在恢复写入前与目标 INTENT executor_id 比较。
- 禁止替代物：`client.executor_id` 字符串相等（claim、多值映射下不唯一）；单一 `_pubkey` 验签（不证明公钥属于该 executor）；Receipt 字段一致性；Journal 链完整性。
- 部署前提 `UNKNOWN`：是否单 executor 单 Store、OS 身份映射是否实际单值（schema 允许多值）——源码无法判定，需部署事实冻结。

---

## 4. 任务 B — R-B ExecutionStore 归属绑定

### 4.1 Store 当前记录能否证明 operation 属于哪个 executor

**不能**（`SOURCE_CONFIRMED`）：
- `executions` schema（execution_store.py:31-35）：`operation_id` PK / `binding_digest` / `binding_json` / `state` / `result_json` / `error_text` / `receipt_json` / `created_at` / `completed_at`——**无 executor_id 列**。
- `e1c_status` schema（journal_backed_executor.py:116-121）：`operation_id` PK / `binding_digest` / `result_json` / `receipt_json` / `last_applied_seq` / `last_checkpoint_digest`——**无 executor_id 列**。
- `JournalBackedExecutor.__init__`（663-688）只校验 state 与 store 同库（A1_DB_MISMATCH，672-677），**无 executor_id 归属绑定**。
- 生产构造点 `UNKNOWN`：src 内无 `JournalBackedExecutor(...)` 生产调用点（仅测试构造），承接 C1 §11 / C2-A §102。

### 4.2 恢复时如何验证 Journal RESULT 与 Store 记录的归属一致

通过**内容核对**，不是归属核对（`SOURCE_CONFIRMED`）：
- `_reconcile_existing_record`（694-745）：幂等命中处，用 `load_full_record`（同 con）读完整 Store 行，核对 operation_id / binding_digest / result / receipt 四字段，缺失、NULL、不可解析、冲突均 fail closed。
- `_reconcile_recovered_with_store`（747-818）：恢复侧，四字段核对 + `binding_json` 经 `ToolCallBinding.from_dict` 重建，要求 `rebuilt.operation_id == operation_id` 且 `rebuilt.binding_digest == binding_digest`（804-814）。
- 这些都是"内容一致性/绑定自洽"检查，**不含任何 executor_id 归属比较**。它们证明"这条 RESULT 的内容与本地记录吻合"，不证明"这个 Store 属于当前 executor"。

### 4.3 Store 缺失、冲突、被替换时的行为

| 情形 | 当前行为 | 证据 |
| --- | --- | --- |
| 缺失（幂等命中） | `RECONCILIATION_STORE_MISSING` fail closed，不 INSERT、不 return | journal_backed_executor.py:709-714 |
| 缺失（恢复/replay） | `RECOVERY_STORE_MISSING` fail closed（H1'），不 INSERT、不推进游标 | journal_backed_executor.py:769-775 |
| 字段冲突 | `RECONCILIATION_CONFLICT` / `RECOVERY_CONFLICT` fail closed，不覆盖 | :738-745 / :796-818 |
| 无法核对（NULL/解析失败） | `RECONCILIATION_FIELD_INVALID` / `RECOVERY_FIELD_INVALID` fail closed | :715-736 / :776-794 |
| **被"同内容不同来源"替换** | **无法发现**：Store 无归属列，若替换后四字段仍一致，核对通过 | `SOURCE_CONFIRMED`（schema 无归属字段） |

### 4.4 是否存在仅凭 operation_id 或字段相等就恢复的路径

**存在**（`SOURCE_CONFIRMED`）：
- 三条恢复路径全部以"operation_id + binding_digest（从 pending binding payload 派生）+ 四字段内容一致 + 单一 `_pubkey` 验签"作为恢复依据，**没有一条比较 executor_id 身份归属**。
- `derive_request_identity`（375-396）派生的是绑定内容（14 字段 ToolCallBinding），不是身份。
- 关键含义：在多 executor 共享 Journal、或本地 Store 被跨进程复用（`UNKNOWN`）的部署下，"四字段相等 + 单一公钥验签通过"不能证明恢复者有权恢复该 op。除非部署上 Store 与 executor 严格一一对应——但 src 无此绑定，属 `UNKNOWN`，不得假定。

### R-B 可信边界（`DESIGN_REQUIRED`）

- 已具备：完整记录同事务读取（`load_full_record`）、四字段核对、binding_json 自洽、H1' 缺失不 INSERT。
- 缺失：Store/State 与 executor_id 的可信归属绑定（持久化字段或可信部署绑定）。
- 禁止替代物：字段相等、`binding_digest` 一致、`receipt_json` 一致——均为内容完整性，不是归属证明。
- 兼容性影响：若选新增 executor_id 列，需处理历史行回填/兼容；若选部署绑定，需新增部署资产且 src 当前无绑定代码。

---

## 5. 任务 C — R-C 客户端验签信任

### 5.1 客户端如何获得 executor_id 对应的 Receipt 验签公钥

- 通过构造参数 `executor_public_key` 注入（`JournalBackedExecutor.__init__` 663-664，`self._pubkey = executor_public_key` 679）。
- **单一公钥**，不按 executor_id 查表；replay（891-895）与路径 B（988-992）都用 `self._pubkey`。
- `JournalClient`（client.py 全文）不持有任何公钥字段。
- 测试中直接 `executor_public_key=self.exec_key.public_key()`（test_e1_9_c_integration.py:196）。

### 5.2 公钥是否来自可信注册表，而不是客户端普通构造参数

- 服务端有 `executor_public_keys` 注册表（service_config:56、234-239 `public_key_for`），写入验签使用（service:201）。
- 客户端恢复侧：**来自普通构造参数，无注册表**。恢复验签不查 `public_key_for` 或其等价物。
- 结论（`SOURCE_CONFIRMED`）：R-C 客户端化当前缺失，承接 C2-A §16.4 / C2-B §6.3。

### 5.3 未注册 executor、未知公钥、密钥轮换分别如何处理

| 情形 | 服务端写入侧 | 客户端恢复侧 |
| --- | --- | --- |
| 未注册 executor_id | `public_key_for` → `ServiceConfigError` → `authorize` 转 `CallerIdentityError` fail closed（identity:318-322）；配置期强制 identity map 的 executor 都有公钥（I04） | **无等价检查**：单一 `_pubkey`，无 executor_id→公钥映射 |
| 未知/错误公钥 | 验签失败 → `ReceiptValidationError` → `ServiceError`（service:211-212）；V04/V3-04/V3-05 覆盖 | 单一 `_pubkey` 与目标 executor 公钥不符时，验签或 EXECUTOR_ID_MISMATCH（validator:199-200 / 208-221）失败——安全侧 fail closed，但**多 executor replay 将无法工作** |
| 密钥轮换 | 注册表 deploy-time 固定，"NO runtime API"（service_config:11-19），无轮换机制 | 单一 `_pubkey`，无 key-id 概念；C2-D 的 `allocation_keys_for`（service_config:273-290）只覆盖 **Allocation Receipt 的 coordinator key**，不覆盖 Execution Receipt 的 executor key |

### 5.4 Receipt 验签与 Journal Entry 验签是否被明确区分

**是**——两种不同签名域、不同密钥、不同验证位置（`SOURCE_CONFIRMED`）：
- **Journal Entry**：域 `e1-journal-entry-sign-v1`（journal.py:92）；字段集含 `executor_id`（journal.py:99-111）；用服务端 `verify_key` 验（`_verify_entry`，journal.py:537+，`:531-532`）；返回前逐条验签（`find_signed_entry` journal_idempotency.py:149、`entries_from` journal.py:511）；客户端 `verify_integrity`（journal.py:572）全前缀校验。
- **Execution Receipt**：v2/v3 用 executor 私钥签（`er.verify_execution_receipt`，validator:208-221），域在 `execution_receipts.py`。
- **客户端恢复的组合方式**：`recover_result_from_entry`（314-367）① 重算 envelope `payload_digest`（343-347，Journal envelope digest，非 entry 签名）；② Receipt 验签（350-357，用 `_pubkey`，`intent_executor_id=entry.get("executor_id")`）。客户端**不直接验 entry_signature**——它信赖"服务端返回的 entry 已在服务端验签"这一前提。
- 边界结论：`entry.executor_id` 被服务端 entry 签名覆盖（可信读取），客户端把它用作 Receipt 字段核对的 `intent_executor_id`，比"客户端 claim"强；但仍不是 R-A2 的"当前进程身份锚点"。Receipt 验签证明"receipt 由某 executor 私钥签发且与 envelope 字段一致"，不证明"当前进程有权恢复"。

### R-C 可信边界（`DESIGN_REQUIRED`）

- 已具备：服务端按 executor_id 的公钥注册表 + 写入侧强制验签；Journal Entry 独立签名域；客户端恢复时 Receipt 验签 + envelope digest 重算。
- 缺失：客户端按 executor_id 选公钥的可信注册表；Execution Receipt 侧密钥轮换设计（Allocation 侧 key-id 机制不覆盖）。
- 禁止替代物：单一 `_pubkey` 验签通过（不证明公钥属于目标 executor）；entry.executor_id 字段（是签名覆盖的身份字段，但不是当前进程身份）。

---

## 6. 任务 D — 恢复路径统一审计（身份校验矩阵）

### 6.1 三条路径当前控制流（当前 BASE）

```
execute_with_journal (923-1079)：单一 write_transaction (944)
  ├─ derive_request_identity (934) → op/bd/binding 派生 + 三项一致性校验 (935-940)
  ├─ (0) verify_integrity (946-950)                        ← L1（服务端全前缀）
  ├─ (1) judge_g2_state (953-963)；BEHIND → _replay_behind (848-921)
  │      replay 逐条：seq 连续(868) / prev_digest(870) / checkpoint-entry digest(872-874)
  │        / INTENT先于RESULT(883-885) / recover_result_from_entry(891-895, 单一_pubkey)
  │        / _reconcile_recovered_with_store(902-905) / put_status(906-911) / set_sync(918-921)
  ├─ (2) 本地幂等命中 (965-979)：get_status → binding 比较 → _reconcile_existing_record(975-978)
  │        → :979 直接 return local["receipt"]           ← 路径 A：P-10 短路点
  ├─ (3) 路径 B (981-1008)：get_entry(RESULT)(986) → recover_result_from_entry(988-992)
  │        → _reconcile_recovered_with_store(993-996) → put_status/set_sync → return(1008)
  └─ (4-6) 正常 dispatch (1010-1079)
```

### 6.2 身份校验矩阵

| 校验项 | 路径 A：本地幂等命中 | 路径 B：local is None + Journal RESULT | 路径 C：Replay |
| --- | --- | --- | --- |
| 本地状态命中 | `get_status`(966) | 未命中（进入 981） | 由 replay 写入(906-911) |
| operation_id + binding_digest | 派生一致性(934-940) + binding 比较(968) | 派生一致性 + `recover_result_from_entry` envelope 核对(336-339) | 派生一致性 + 每 entry envelope 核对 |
| Receipt 验签（本次调用） | **无**（`:979` 直接返回本地 receipt，本次不验签） | 有：单一 `_pubkey`(988-992) | 有：单一 `_pubkey`(891-895) |
| Journal Entry 验签 | 间接（入口 verify_integrity 946-950） | 间接（服务端返回前验签） | 间接（entries_from 逐条验签 journal.py:511） |
| 四字段内容核对 | `_reconcile_existing_record`(975-978) | `_reconcile_recovered_with_store`(993-996) | `_reconcile_recovered_with_store`(902-905) |
| 当前进程身份 vs INTENT executor | **无** | **无** | **无** |
| 客户端 executor_id 比较 | **无** | **无** | **无** |
| Store 归属比较 | **无**（schema 无归属列） | **无** | **无** |
| 失败不推进游标 | 是（异常回滚事务） | 是（核对在前，set_sync 1004-1007） | 是（核对在前，set_sync 918-921） |

（`SOURCE_CONFIRMED` + `CONTROL_FLOW_INFERRED`；本阶段未动态复现）

### 6.3 任何本地幂等短路是否可能绕过身份验证

**是，但需精确表述**（`CONTROL_FLOW_INFERRED`）：
- 路径 A 在 `:979` 直接 return，**连恢复侧唯一存在的密码学检查（Receipt 验签）都在本次调用跳过**——返回的是本地已存 receipt（当初写入时由服务端验过或本地签署）。
- 但"绕过身份验证"不是路径 A 特有：R-A2 身份比较在**三条路径全部缺失**。路径 A 并非"比 B/C 少了一道身份检查"，而是 A/B/C 都没有身份检查，A 额外跳过本次 Receipt 验签。
- 风险前提：若本地 `e1c_status` 被跨 executor 共享/污染，路径 A 会把该 op 的 receipt 无身份复验地返回。当前由 A1 单库锁 + H1' 缓解"补齐型写入"，但无身份归属绑定。

### 6.4 Replay 写入本地状态后是否存在相同问题

**是**（`CONTROL_FLOW_INFERRED`）：
- Replay 用单一 `_pubkey` 验签 + 四字段核对后写 `put_status`/`set_sync`（906-921）；随后同一 op 再调用走路径 A 幂等命中直接 return。故 Replay 是路径 A 的上游输入源之一，Replay 写入的 local 状态同样无身份再验。
- 约束事实：Replay 的 `_reconcile_recovered_with_store` 要求 Store 有匹配行（H1'），因此 Replay 只能恢复"本地 Store 已有完整行"的 op——这事实上限制了范围，但 Store 无归属列，该集合 ≠ "当前 executor 的 op 集合"（除非部署上一一对应，`UNKNOWN`）。
- W05 语义（test_e1_9_c_integration.py:580-592）仍禁止 replay 为他人 op 伪造 Store 行；当前 C2-C2 通过 `RECOVERY_STORE_MISSING` fail closed 保持该语义。

---

## 7. 已有测试覆盖与缺失测试

### 7.1 已有覆盖（只读引用，未运行）

| 测试 | 覆盖内容 | 边界 |
| --- | --- | --- |
| `test_e1_9_b_identity.py` I01-I08 | OS 身份→executor_id 写入授权、未知身份/越权 claim 拒绝、OS-backed 要求、生产 identity mode | 仅写入侧 `authorize`；不覆盖 `authorize_read` 的 identity→唯一 executor |
| `test_e1_9_b_service.py` / `_b_ipc.py` P06/P10 | 真 pipe 身份、生产 impersonation 路径 | transport 身份，不覆盖恢复身份比较 |
| `test_e1_9_b_receipt.py` V04/V05/V3-04/05 | 错误签名 key、executor_id mismatch、unknown key-id | 服务端写入验签侧 |
| `test_e1_9_c_integration.py` W05 / B01-B04 | replay 不伪造他人 op store 行；replay store 核对/fail closed/游标一致 | 内容核对，无身份归属 |
| `test_e1_9_c_real_gate.py` G02 | 真实四门恢复不重派 | 恢复正确性，无身份 |
| `test_allocation_snapshot_binding.py` | Allocation Snapshot 内容绑定（C2-D） | Allocation 侧，非 Execution Receipt executor key |

### 7.2 缺失测试（承接 C2-B §8 T16）

| 场景 | 当前可测性 | 状态 |
| --- | --- | --- |
| T16-A 当前进程身份 ≠ op 身份 | 缺 R-A2 身份锚点，无法构造可信身份 | `DESIGN_HOLD` |
| T16-B 客户端未知 executor_id / 注册表缺失 | 客户端无注册表，无等价检查 | `DESIGN_REQUIRED` |
| T16-C Store 归属冲突 | schema 无归属字段，无法构造 | `FUTURE_DESIGN_TEST` |
| T16-D INTENT/RESULT 身份关联（客户端恢复侧） | 服务端写入已覆盖，客户端无 | `DESIGN_REQUIRED`（客户端侧） |
| OS 身份多值映射下的恢复唯一性判定 | `frozenset[str]` 多值，无唯一性机制 | `FUTURE_DESIGN_TEST`（依赖部署事实，`UNKNOWN`） |
| 幂等命中路径（A）的本次 Receipt 复验 / 身份比较 | 当前 `:979` 直接 return | `DESIGN_REQUIRED` |
| 跨 executor 混合 replay 的身份归属拒绝 | 单一 `_pubkey` + 无归属 | `DESIGN_HOLD` |

---

## 8. 可选设计方案及其安全假设、代价与兼容性

> 本节只列**候选**与安全属性分析，**不选定、不实现**。方案可组合，非互斥。

### 8.1 R-A2 候选

| 方案 | 可信来源 | 验证位置 | 安全假设 | 代价 | 兼容性 |
| --- | --- | --- | --- | --- | --- |
| A2-1 OS 身份单值化 + 恢复前比较 | OS 身份（transport）→ 唯一 executor_id | 三条路径恢复写入前，比较认证身份与目标 INTENT executor_id | 部署期 OS 身份→executor_id 严格单值（当前 schema 允许多值） | 收紧部署配置；多 executor 同账号部署不可行 | 不改协议/schema，仅加检查点 |
| A2-2 可信部署进程/Store 绑定 | 部署配置绑定进程→executor_id（或 Store→executor_id） | 同上 | 部署绑定不可被客户端篡改 | 新增可信部署资产；src 无绑定代码 | 不改协议，改部署 |
| A2-3 认证会话票据 | 服务端签发的短期恢复票据 | 恢复请求携带票据，服务端/客户端验 | 票据不可伪造、不过期滥用 | 新协议字段 + 签发/验签链 | 改 IPC/API |

### 8.2 R-B 候选

| 方案 | 可信来源 | 安全假设 | 代价 | 兼容性 |
| --- | --- | --- | --- | --- |
| B-1 持久化归属列 | executions / e1c_status 新增 executor_id，恢复时三方比较（Store 归属 == 认证身份 == INTENT executor） | 归属列写入受可信控制 | schema 变更 + 历史行回填/兼容 | 改 schema；需迁移策略 |
| B-2 部署级一一对应绑定 | Store 实例与 executor 一一对应的外部可信配置 | 部署保证不共享 Store | 新增部署约束；src 无绑定代码 | 不改 schema，改部署 |

### 8.3 R-C 候选

| 方案 | 可信来源 | 安全假设 | 代价 | 兼容性 |
| --- | --- | --- | --- | --- |
| C-1 客户端可信注册表 | 客户端持 executor_id→公钥只读镜像，按 entry.executor_id 选公钥验 Receipt | 镜像分发可信、与服务端注册表一致 | 客户端需可信配置分发；替换单一 `_pubkey` | 改客户端注入接口 |
| C-2 服务端代验 | 客户端恢复不自行验签，请求服务端验签后返回 verdict | 服务端可信 + IPC 完整 | 改 IPC/API；客户端信任面扩大到服务端 | 改协议 |

### 8.4 组合倾向（非选定）

- 承接 C2-A §14.6 / C2-B §6.3：R-A2 + R-B 倾向同时具备——R-A2 证明"当前 op 是我的"，R-B 证明"这个 Store 是我的"；R-C 解决验签公钥选取，**不替代** R-A2/R-B。
- 最低组合取决于部署形态（`UNKNOWN`）：若部署已严格单 executor 单 Store 且 OS 身份单值，A2-1 + B-2 + 现有单一 `_pubkey` 可能足够；若多 executor 共享 Journal/Store，则 A2-1/2 + B-1 + C-1 必需。**须先冻结部署事实才能选定。**

---

## 9. 进入实现前必须先冻结的设计项

按依赖顺序（后者依赖前者）：

1. **"当前调用者"在客户端恢复语境下的定义**：是 OS 身份（服务端可见）还是客户端 claim（`JournalClient.executor_id`，不可信）？服务端读取路径只见 OS 身份，客户端恢复进程持有的本地 Store 身份如何建立？——这是 R-A2 的根问题，不冻结则所有路径检查无语义。
2. **R-A2 身份锚点机制**（A2-1/2/3 选一或组合）及其可信来源；OS 映射是否单值化（当前 `frozenset[str]` 多值）。
3. **Store 归属模型**（B-1 持久化列 vs B-2 部署绑定）及历史数据兼容/迁移策略。
4. **客户端公钥来源**（C-1 注册表 vs C-2 服务端代验）及 Execution Receipt 侧密钥轮换策略（Allocation 侧 key-id 机制不覆盖）。
5. **三条路径的检查点统一位置**：入口统一 vs 每路径分别；须显式覆盖路径 A 幂等短路（`:979` return 前），否则身份检查可被短路绕过。
6. **幂等命中是否强制本次 Receipt 复验 / 身份复验**：影响现有幂等语义与性能，须评估兼容性。
7. **H1′ 与新机制的关系**：fail-closed 四字段核对是内容完整性，不替代身份归属；解除 H1′ 的前提须明确为"R-A2+R-B（+按需 R-C）到位"。
8. **部署事实冻结**：单/多 executor、Store 是否共享、OS 身份映射是否实际单值——`UNKNOWN`，需部署方确认；否则无法选定 8.4 的最低组合。

上述任一未冻结即进入实现，将出现"检查字段相等却宣称身份绑定"的安全误断——本阶段明确禁止。

---

## 10. 本阶段判定与边界

| 项 | 判定 | 说明 |
| --- | --- | --- |
| 任务 A（R-A2） | `DESIGN_REQUIRED` | OS 身份可信传输已具备；恢复进程→唯一 executor 的锚点与比较缺失 |
| 任务 B（R-B） | `DESIGN_REQUIRED` | 四字段内容核对已具备；Store 归属绑定（列或部署）缺失 |
| 任务 C（R-C） | `DESIGN_REQUIRED` | 服务端注册表 + 写入验签已具备；客户端注册表与轮换缺失 |
| 任务 D（三路径统一） | `DESIGN_HOLD` | 三路径均无身份比较；路径 A 另跳过本次 Receipt 验签；Replay 是其上游输入 |
| C2-C3 overall | `DESIGN_REQUIRED`（前置审计完成，未进入实现） | 先冻结 §9 八项，再决定是否拆独立实现阶段 |

**未验证 / 未声称事项：**
- 本阶段未修改任何生产代码、测试、协议、Schema、配置；未运行 pytest/Cargo/Rust/Halo2。
- 所有控制流结论为 `SOURCE_CONFIRMED` 或 `CONTROL_FLOW_INFERRED`，**未动态复现**；不声称任何身份攻击已被实测阻断或实测可达。
- 不声称 R-A2/R-B/R-C 已实现；不声称 H1′ 已解除；不声称跨存储原子性、exactly-once、匿名性或 ZK 性质。
- 不进入 C3/C4/C5，不处理 H1′ 的具体实现取舍。
- C2-D 的内容完整性结论与本报告的身份/归属结论是**不同维度**，互不替代。

---

**本阶段停止声明：B1-4.6-C2-C3-DESIGN-AUDIT — 只读审计报告完成，等待独立复核**

（推送并 local/tracking ref/ls-remote 三方 SHA 核验、parent=BASE `10529dc`、唯一文件差异、worktree/index clean 后由交付答复确认；本阶段到此停止，不自行进入 C2-C3 实现、不冻结方案、不改生产代码。）
