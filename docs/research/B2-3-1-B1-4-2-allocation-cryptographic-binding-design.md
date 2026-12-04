# B1-4.2 — Allocation Cryptographic Binding Design

> 只读设计阶段。未修改生产代码、测试代码、任何凭证格式、Journal schema/envelope 或 Coordinator 数据库。本文件是唯一新增文件。

## 0. 结论摘要

推荐主方案：**B — 独立 Allocation Receipt，由 Coordinator 与 Budget Receipt 在同一事务中签发并持久化**。保留 **A — 扩展 Budget Receipt** 作为低复杂度基线。**C — Commitment + ZKP** 当前不引入；只有在明确要求隐藏 `scope_id` / `amount` / `resource_root_id` 等字段时才需要，并必须先定义具体证明关系与成本边界。

理由不是“独立凭证更漂亮”，而是源码事实：

1. 现有 `BudgetReceipt` 严格字段集固定为 v1，签名 payload 中没有 Allocation 字段；Client 的 `consume_with_allocation()` 虽然发送了 Allocation 参数，但 `expected` 检查与 `consume()` 完全相同，不能证明这些参数被 Coordinator 签名接受。
2. Coordinator 的 `allocation_intents.binding_digest` 与 Gateway 本地 `allocation_receipt_bindings.allocation_binding_digest`、Journal 的 `binding_digest` 是三个不同对象，没有任何一个是独立签名的 Allocation 凭证。
3. `ExecutionReceipt` v1/v2 绑定 `budget_receipt_digest`，但不含 Allocation 摘要；Journal RESULT 服务端强制 v2 Execution Receipt，只验证 Executor 签名与 INTENT/RESULT 一致性，不验证 Allocation 授权真实性。
4. 因此当前链条只能证明“同一 `operation_id` 下有预算消费、ToolCallBinding、执行回执和 Journal 记录”，不能证明“Coordinator 按可信配置批准了该 Root/Scope/Amount 且该批准属于这次 D_E 与这次执行”。

阶段状态：**PASS**（设计完成；实现未开始）。

---

## 1. Git 基线与发布信息

| 项 | 值 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 发布仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `909c4aa17fe86cd51570ae79d2a3cdfa2bcd61a6` |
| BASE 来源 | B1-4.1 最终报告提交 |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-2-allocation-crypto-binding-design` |
| Parent SHA | `909c4aa17fe86cd51570ae79d2a3cdfa2bcd61a6` |
| 实际报告提交 SHA | 见最终答复（提交哈希自引用，无法在报告写入时预先确定） |
| 唯一变更文件 | `docs/research/B2-3-1-B1-4-2-allocation-cryptographic-binding-design.md` |

门禁记录：本地 HEAD 精确等于 BASE；工作区与暂存区干净；`git cat-file -t BASE` 为 `commit` 且 `git show --no-patch` 可读；远端目标分支不存在，无冲突；`AUTO_MERGE.lock` 为既有 0 字节文件，仅只读记录，未触碰、未清理。

生产代码与测试代码零改动的发布证据：报告提交后 `git diff-tree --no-commit-id --name-only -r HEAD` 只应返回本报告文件，`git status --short` 应为空。实际核验结果在最终答复中给出。

---

## 2. 源码检查范围与关键位置

本次直接从 BASE 源码核查，未以旧报告替代源码。

| 文件 | 关键位置 | 核查内容 |
| --- | --- | --- |
| `src/online_budget/receipts.py` | 11–29, 32–35, 38–70 | BudgetReceipt 结构、签名、严格字段集、expected 检查 |
| `src/online_budget/coordinator.py` | 152–201, 565–736 | operations/receipts/allocation 表、同事务 Allocation consume、Intent binding 计算 |
| `src/online_budget/client.py` | 116–169 | 普通 consume 与 allocation consume 的 Receipt expected 检查 |
| `src/online_budget/adapter.py` | 126–131, 237–249, 405–458 | Gateway 本地 Allocation 缓存、本地 digest、admission 分支、Receipt 取回 |
| `src/online_budget/e1_runtime.py` | 88–114, 117–137, 157–182, 593–621 | E1AllocationAdmission、PendingExecution、D_E、第 5 步接入 |
| `src/online_budget/execution_receipts.py` | 11–18, 47–83 | Execution Receipt v1/v2 严格字段集与验证 |
| `src/online_budget/executor.py` | 329–351, 427–585 | Receipt 构造、E1 四道门禁、BudgetReceipt digest 绑定 |
| `src/online_budget/journal.py` | 88–96, 98–123, 145–161, 504–589 | envelope 域、字段集、payload_digest、完整性验证 |
| `src/online_budget/journal_receipt_validator.py` | 1–34, 67–168 | RESULT 强制 v2 Receipt 及字段绑定 |
| `src/online_budget/journal_service.py` | 154–216 | INTENT/RESULT 追加、signed INTENT 解析、Receipt 校验调用 |
| `src/online_budget/journal_backed_executor.py` | 241–278, 286–295, 428–545 | 恢复、请求身份派生、INTENT→Dispatch→RESULT 顺序 |
| `src/online_budget/allocation_authority.py` | 1–8, 33–51, 66–83, 86–147 | 部署方可信配置、快照、fail-closed 校验 |

未检查：Rust D11 服务内部实现、HTTP server 路由处理细节、Journal client 传输层内部、ExecutionStore 完整 schema；这些不影响本报告对 Python 侧凭证链的结论，但影响后续实现的具体改动点。未开展全仓审计。

---

## 3. 现有事实冻结

### 3.1 Budget Receipt

| 属性 | 源码事实 |
| --- | --- |
| 结构 | `payload` + `signature_b64`，`receipt_digest = digest({payload, signature_b64})`（`receipts.py:11–21`） |
| 签名者 | Coordinator，`sign_budget_receipt()` 以 `canonical_json_bytes(payload)` 签名（`receipts.py:32–35`） |
| 验证者 | Client、Adapter cache、E1 Executor Gate 3 等使用 `verify_budget_receipt()` 与 Coordinator 公钥 |
| 版本 | 固定 `receipt_version == 1`，严格字段集见 `receipts.py:47–53` |
| 已绑定字段 | `coordinator_id`, `coordinator_key_id`, `global_budget_id`, `global_sequence`, `gateway_id`, `lease_id`, `global_lease_grant_digest`, `execution_grant_digest`, `operation_id`, `request_digest`, `lease_used_count`, `global_used_count`, `committed_at` |
| `request_digest` | E1 中精确为 D_E（`e1_runtime.py:593–621`；`executor.py:530–557`） |
| Allocation 字段 | **不在签名 payload 中**；无 `resource_root_id` / `scope_id` / `amount` / `config_snapshot_id` / `resource_owner_id` |

`client.consume()` 与 `client.consume_with_allocation()` 的 `expected` map 相同，均只检查预算字段（`client.py:127–138`、`157–168`）。因此调用 `/v1/allocation/consume` 得到的仍是普通 Budget Receipt；它证明预算消费与 `request_digest`，不证明 Allocation 授权参数。

### 3.2 Allocation Intent

Coordinator `consume_with_allocation()`（`coordinator.py:565–736`）在同一 `BEGIN IMMEDIATE` 事务中：

1. 从部署方 `TrustedAllocationAuthority` 读取并校验 root/scope/capacity/snapshot（`577–586`, `672–675`）；
2. 形成 `intent_binding = {operation_id, resource_root_id, resource_owner_id, scope_id, amount, config_snapshot_id, request_digest}`，以 `sha256:` 前缀计算 `binding_digest`（`603–612`）；
3. CAS 占用额度（`701–705`）；
4. 插入 Operation、Budget Receipt、Allocation Intent，提交（`715–731`）。

必须区分三层事实：

| 层 | 内容 | 能否独立验证 |
| --- | --- | --- |
| SQLite 持久化事实 | `allocation_intents` 保存 root/owner/scope/amount/snapshot/binding_digest/operation_id（`coordinator.py:189–199`） | 否，仅数据库状态 |
| Coordinator 事务校验事实 | 同事务校验配置、额度、幂等、grant、request_digest（`coordinator.py:577–736`） | 只能由 Coordinator 日志/凭证间接证明 |
| Coordinator 签名凭证事实 | 目前只签 Budget Receipt，字段集不含 Allocation 参数（`receipts.py:47–53`） | 是，但不含 Allocation 授权证明 |

Gateway 本地 `allocation_receipt_bindings` 表（`adapter.py:126–131`）和 `_allocation_binding_digest()`（`adapter.py:237–249`）只是本地缓存与防冲突检查。它使用 domain `agent-allocation-admission-v1`，字段为 `operation_id/request_digest/resource_root_id/scope_id/amount`，**不含** `resource_owner_id`、`config_snapshot_id`，且与 Coordinator 的 `binding_digest` 计算方法不同。不能把它描述为独立签名凭证。

因此当前存在三个不同 digest：

- `allocation_intents.binding_digest`：Coordinator 侧 Intent binding，未被签名；
- `allocation_receipt_bindings.allocation_binding_digest`：Gateway 本地缓存 binding，未被签名；
- Journal `binding_digest`：`ToolCallBinding` 的 digest，由 pending binding payload 派生（`journal_backed_executor.py:286–295`），语义完全不同。

### 3.3 Execution Receipt

| 属性 | 源码事实 |
| --- | --- |
| v1 字段 | `execution_receipts.py:11–15` |
| v2 字段 | v1 + `executor_authorization_digest`（`execution_receipts.py:16–18`） |
| 签名者 | Executor，`sign_execution_receipt()`（`execution_receipts.py:42–44`） |
| 绑定 | `binding_digest`、`budget_receipt_digest`、`arguments_digest`、`result_digest`；v2 另含 `executor_authorization_digest` |
| Allocation 字段 | **无** `allocation_receipt_digest` 或任何 Allocation 授权摘要 |
| 生成 | `executor.py:329–351`；`receipt_version = 1 if authorization_digest is None else 2` |
| E1 | `execute_e1()` 强制 Authorization，因此产出 v2（`executor.py:444–447`, `574–584`） |

Execution Receipt 的 `budget_receipt_digest` 证明“这次执行使用该 Budget Receipt”，但不证明 Budget Receipt 来自哪种 admission 模式，也不证明 Allocation 参数。

### 3.4 Journal

Journal INTENT envelope 严格为 `{operation_id, binding_digest, executor_id}`；RESULT envelope 严格为 `{operation_id, binding_digest, result, execution_receipt}`（`journal.py:145–161`）。

Journal 自身提供：

- entry hash chain、checkpoint、entry signature、payload_digest 重算（`journal.py:504–537`）；
- helper column 与 signed entry 交叉校验、seq 连续、INTENT-before-RESULT（`journal.py:539–589`）；
- RESULT 服务端强制 Execution Receipt v2、严格字段集、Executor 签名、executor_id/operation_id/binding_digest/result 绑定（`journal_receipt_validator.py:67–168`）；
- `journal_backed_executor.py` 在 Dispatch 前追加 INTENT，RESULT 在本地提交前写入，并从 signed RESULT 恢复原始 Receipt（`428–545`, `241–278`）。

Journal **不能**独立验证 Allocation 授权：envelope 无 Allocation 字段，validator 无 Coordinator Allocation 凭证输入，v2 Execution Receipt 无 Allocation 摘要。Journal 签名证明的是“日志完整性”，不是“Allocation 授权真实性”。

---

## 4. 必须建立的绑定链

目标链：

```text
Allocation Authority Configuration
  --(部署方可信加载 / config_snapshot_id)-->
Allocation Intent / Allocation Credential
  --(Coordinator 签名 + request_digest=D_E + budget_receipt_digest)-->
Budget Receipt
  --(request_digest=D_E, receipt_digest)-->
D_E
  --(binding_digest + authorization_digest + quote_digest)-->
Execution Receipt
  --(allocation_receipt_digest, budget_receipt_digest, binding_digest)-->
Journal INTENT / RESULT
```

注意：当前 `D_E` 不包含 Allocation 字段（`e1_runtime.py:157–182`）。本设计不修改 D_E；通过 Allocation 凭证中的 `request_digest == D_E` 与 `budget_receipt_digest` 建立绑定。

### 4.1 每条边的责任

| 边 | 生成者 | 签名者 | 验证者 | 绑定对象 | 当前状态 |
| --- | --- | --- | --- | --- | --- |
| Configuration → Intent | Coordinator 读部署方配置 | 配置本身当前无独立签名 | Coordinator | root/owner/scope/capacity/snapshot | 本地可信，外部不可独立验证 |
| Intent → Allocation Credential | Coordinator（方案 B） | Coordinator | Client / 独立验证者 | 字段值 + BudgetReceipt digest + D_E | 当前缺失 |
| Allocation Credential → Budget Receipt | Coordinator 同事务 | Coordinator 双方 | 独立验证者 | `budget_receipt_digest` 与 `request_digest` | 当前 BudgetReceipt 不含反向引用 |
| Budget Receipt → D_E | E1 Runtime 提供 request_digest | Coordinator 签 BudgetReceipt | E1 Gate 3 / 独立验证者 | `request_digest = D_E` | 已存在 |
| D_E → Execution Receipt | Executor Gate 3 校验后 seal | Executor | Journal / 独立验证者 | `budget_receipt_digest`，间接绑定 D_E | 已存在 |
| Execution Receipt → Journal | JournalBackedExecutor | Executor + Journal | 独立验证者 | operation_id/binding_digest/result | 已存在 |
| Allocation Credential → Execution Receipt | 新字段（方案 B） | Executor 签 ExecutionReceipt | 独立验证者 | `allocation_receipt_digest` | 当前缺失 |

---

## 5. 候选方案 A：扩展 Budget Receipt

### 5.1 设计

引入 `BudgetReceipt` v2，仅在 Allocation 模式下签发。严格字段集 = v1 字段 + Allocation 字段，例如：

```text
resource_root_id, resource_owner_id, scope_id, amount,
config_snapshot_id, allocation_binding_digest, admission_mode="allocation"
```

v1 保留给普通 `consume()`；v2 由 `consume_with_allocation()` 签发。`receipt_version` 成为模式区分符，`verify_budget_receipt()` 按版本使用不同严格字段集。

### 5.2 性质

- 密码学闭包成立：BudgetReceipt v2 的 payload 被 Coordinator 签名，且 `receipt_digest = digest({payload, signature})`；ExecutionReceipt 的 `budget_receipt_digest` 因此**间接承诺** Allocation 字段。
- 不需要新增 ExecutionReceipt 字段即可形成“BudgetReceipt → ExecutionReceipt → Journal”的传递绑定。
- 独立验证者必须拿到 BudgetReceipt v2 才能看到 Allocation 字段；只拿到 v1 不能证明 Allocation。

### 5.3 风险与代价

1. 现有 `verify_budget_receipt()` 固定 v1（`receipts.py:53`）；Client、Adapter cache 和 E1 Gate 3（`executor.py:554–557`）都需同步接受按版本区分的字段集，否则 v2 会被拒绝。
2. Budget Receipt 语义从“预算消费”扩展为“预算消费 + 资源授权”，模式depend于版本；普通 D10 与 Allocation 的边界容易在调用方出错。
3. `allocation_binding_digest` 若只放字段摘要，验证者仍需信任字段值来自 Coordinators 的配置校验；签名覆盖字段值才解决该问题。
4. key rotation 仍由 `coordinator_key_id` 与字段集处理，但版本/模式耦合增加解析器复杂度。

### 5.4 定位

A 是可实现的低复杂度基线，密码学上并非不足；但其代价是把 Allocation 语义压入 Budget Receipt，并要求改动所有 Budget Receipt 验证点。它适合在“不能新增独立凭证类型”的约束下采用。

---

## 6. 候选方案 B：独立 Allocation Receipt（推荐）

### 6.1 最小字段结构

建议新类型 `AllocationReceipt`，与 `BudgetReceipt` 平行，严格字段集：

```text
receipt_version: 1
coordinator_id
coordinator_key_id
operation_id
request_digest                              # 必须等于 E1 的 D_E
budget_receipt_digest                       # 与同事务 BudgetReceipt 交叉绑定
config_snapshot_id
resource_root_id
resource_owner_id
scope_id
amount
```

计算属性：

```text
allocation_receipt_digest = digest({
  "domain": "agent-coordinator-allocation-receipt-v1",
  "payload": payload,
  "signature_b64": signature_b64
})
```

签名采用域分离：

```text
signature = CoordinatorKey.sign(canonical_json_bytes({
  "domain": "agent-coordinator-allocation-receipt-v1",
  "payload": payload
}))
```

严格字段集 + 独立签名域可防止把 Budget Receipt 当作 Allocation Receipt 提交，反之亦然。第一期不把 `global_budget_id`、`gateway_id`、`lease_id`、`global_sequence`、`committed_at`、`authority_binding_digest` 放进独立凭证：它们已由被交叉引用的 BudgetReceipt v1 签名，重复复制会扩大版本耦合；若未来要求独立离线验证这些字段，可在 v2 中扩展。

### 6.2 签发与持久化

必须在 Coordinator 同一次 `BEGIN IMMEDIATE` 中完成：

1. 现有校验与容量 CAS 不变；
2. 先形成并签名 BudgetReceipt（字段保持 v1）；
3. 用 `budget_receipt_digest` 与 D_E 形成 AllocationReceipt payload 并签名；
4. 插入 Operation、BudgetReceipt、Allocation Intent、**AllocationReceipt**；
5. 提交。

重试同一 `operation_id` 时，必须返回持久化的**原始 payload 与 signature**，不得重新签名或重新计算时间字段；否则 `allocation_receipt_digest` 会变化，破坏幂等。

### 6.3 与 Budget Receipt 的关系

推荐：**AllocationReceipt 必须包含 `budget_receipt_digest`**。理由：

- 它是“同一次准入”的显式交叉引用；
- 可检测“同一 BudgetReceipt 配另一个 AllocationReceipt”替换；
- 与 D_E 双重绑定，避免只依赖 `operation_id`。

是否让 BudgetReceipt 反向包含 `allocation_receipt_digest`：不建议。那会改变 BudgetReceipt v1 字段集，破坏现有 E1 Gate 3 与所有普通 D10 验证路径。反向引用由 AllocationReceipt 单向指向 BudgetReceipt 即可形成可验证关系。

### 6.4 Execution Receipt 与 Journal 的未来接口

方案 B 的实现阶段需要新增 ExecutionReceipt v3：

```text
RECEIPT_FIELDS_V3 = RECEIPT_FIELDS_V2 | {"allocation_receipt_digest"}
```

普通 D10 仍产 v1/v2；E1 Allocation 模式产 v3。Journal validator 需要按模式接受 v2 或 v3，并对 v3 强制 `allocation_receipt_digest` 与 provided AllocationReceipt 摘要一致。当前 Journal RESULT envelope 已含 `execution_receipt`，因此最小改动可把 Allocation 摘要放在 ExecutionReceipt 内，不改 envelope。

但若要让 Journal INTENT 也证明“这次执行已获得 Allocation 授权”，需要未来增加版本化 envelope 字段 `allocation_receipt_digest`（例如 `e1-journal-intent-v2` / `e1-journal-result-v2`）。这是 B1-4.3+ 的明确实现边界，不属于本阶段。

### 6.5 Client 与独立验证者

- Client：`consume_with_allocation()` 返回 `(BudgetReceipt, AllocationReceipt)` 或显式凭证包；两个凭证分别用 Coordinator 公钥验证，并交叉验证 `budget_receipt_digest` 与 `request_digest`。
- Adapter：本地 `allocation_receipt_bindings` 保留为缓存，不再承担“授权证明”角色；缓存只做操作幂等与字段冲突检测。
- 独立验证者：不读 Gateway cache，不读 Coordinator SQLite；只使用签名凭证、可信公钥注册表、可信配置快照/承诺和 Journal 记录。

### 6.6 Key rotation

- `coordinator_key_id` 必须在两个 Receipt 中出现；验证者使用受信任的 `key_id → public_key + validity window` 注册表。
- 轮换期间新凭证用新 key 签名；历史凭证用注册表中保留的旧 key 验证。
- 不得以“当前 active key”验证所有历史凭证，否则轮换会让历史链失效。
- `config_snapshot_id` 与 key rotation 独立：配置变化不应要求换签名密钥，但旧 snapshot 必须可解析或提供承诺。

### 6.7 隐私边界

当前不要求隐藏 Root/Scope/Amount，因此默认公开这些字段。若后续要求隐藏，可在 AllocationReceipt 中放入 commitment，并保留公开 `operation_id`、`request_digest`、`budget_receipt_digest`、`config_snapshot_id` 或 snapshot commitment；具体见方案 C。

---

## 7. 候选方案 C：Commitment + ZKP

### 7.1 是否需要

当前需求是**授权真实性、跨凭证绑定、重放检测**，不是字段保密。Coordinator 签名 + 摘要引用已经可以证明这些性质。引入 ZKP 会增加证明生成、验证、可信设置/通用设置、电路与配置变更管理成本。因此当前**不引入 ZKP**。

不能仅以“已有 Halo2 工具链”为由引入 ZKP。

### 7.2 若未来要求隐藏字段

可设计：

```text
public:
  operation_id, request_digest(D_E), budget_receipt_digest,
  allocation_receipt_digest, config_snapshot_commitment,
  commitment_to_scope, commitment_to_amount, nullifier

private witness:
  resource_root_id, resource_owner_id, scope_id, amount,
  config_snapshot, Coordinator receipt/signature evidence
```

需要证明的性质：

1. `scope_id` 属于 `resource_root_id`，且 owner 关系在承诺的 snapshot 中成立；
2. `amount` 为正且不超过承诺 snapshot 中的容量/剩余额度约束；
3. 承诺字段与 AllocationReceipt 中签名字段一致；
4. 公开 `request_digest`、`operation_id`、`budget_receipt_digest` 进入证明 public inputs，防止跨 Operation / D_E 重放；
5. nullifier 由 `operation_id + receipt_digest` 派生，防止同一凭证多次使用。

Coordinator 签名负责“谁批准了这些值”，ZKP 负责“这些承诺值满足关系但不公开”。两者不互相替代。

### 7.3 成本与风险

- Groth16 需 per-circuit trusted setup；配置结构变化可能要求新电路。
- Halo2/PLONK 类可减少 trusted setup 负担，但仍需电路工程、证明成本和验证集成。
- 容量是可变状态，把“剩余额度”放进 ZKP 会引入复杂状态承诺；当前 SQLite CAS 更简单可靠。
- 若验证者必须拿到完整配置才能验证 snapshot，隐私收益会被削弱；需要先明确隐藏对象。

结论：C 作为隐私增强候选保留，不作为当前主方案。

---

## 8. A/B/C 对比矩阵

| 维度 | A 扩展 Budget Receipt | B 独立 Allocation Receipt（推荐） | C Commitment + ZKP |
| --- | --- | --- | --- |
| 密码学安全性质 | 签名覆盖 Allocation 字段；经 budget_receipt_digest 传递绑定 | 签名覆盖 Allocation 字段；显式 budget_receipt_digest 与 allocation_receipt_digest 双向引用 | 可增加隐藏关系证明；不改变签名授权本质 |
| 独立验证能力 | 需 BudgetReceipt v2；可验证 | 强；凭证类型独立、关系显式 | 强但依赖证明系统与公共输入设计 |
| 隐私能力 | 无 | 无（默认公开字段） | 可隐藏 Scope/Amount/Root |
| 实现复杂度 | 中低；改 Receipt 版本与所有验证点 | 中；新增凭证/验证器/ExecutionReceipt v3/Journal 适配 | 高 |
| 兼容性 | BudgetReceipt v1/v2 并存；Executor Gate 3 必须改 | BudgetReceipt v1 不变；ExecutionReceipt v2/v3 并存；Journal validator 必须改 | 最高，需新证明工件与验证器 |
| 验证成本 | 低：一次 Ed25519 + 字段检查 | 低：两次 Ed25519 + 摘要交叉检查 | 高：证明验证 + 公共输入检查 |
| 运行成本 | 低 | 低（多一次签名与存储） | 高（证明生成） |
| 密钥管理 | 沿用 Coordinator key，版本/模式耦合 | Coordinator key registry（key_id + 历史 key） | Coordinator key + proving/verifying key 或 SRS |
| Journal 集成难度 | 低；现有 budget_receipt_digest 已足够传递 | 中；需 v3 Receipt，若 INTENT 也要证明需 envelope 扩展 | 高 |
| 主要未解决风险 | 模式混淆；Budget Receipt 语义膨胀 | v3/Journal 升级需同步；旧 snapshot 可解析性 | 证明关系、成本、配置变更、隐私边界未定 |

---

## 9. 八类攻击与防护

前提：攻击者可控制 Planner 输入、修改普通请求字段、重放/拼接凭证、读取 Gateway cache、观察 Journal；不能伪造 Coordinator / Executor / Journal 的有效签名。

| 攻击 | 当前风险 | 方案 B 防护 | 失败输出 |
| --- | --- | --- | --- |
| 1. `operation_id` 重用 | Coordinator 幂等已检查 budget binding；但凭证不显式证明 Allocation 授权 | AllocationReceipt 签 `operation_id`；验证者要求 Budget/Allocation/Execution/Journal 全部同 op | `INVALID` |
| 2. 同 operation 不同 Scope | Coordinator 本地 `AllocationBindingConflict`；外部无法验证 | 签名字段含 `scope_id` + `authority_binding_digest`；与可信 snapshot 重算 | `INVALID` |
| 3. 同 Scope 不同 Amount | 同上 | 签名覆盖 `amount`；`budget_receipt_digest` + `request_digest` 双重绑定 | `INVALID` |
| 4. 同一 AllocationReceipt 换到另一个 D_E | 当前无签名凭证可检 | `request_digest` 被 Coordinator 签名；验证者要求等于重算 D_E 与 BudgetReceipt.request_digest | `INVALID` |
| 5. 同一 BudgetReceipt 配另一 AllocationReceipt | 当前无反向凭证可检 | AllocationReceipt 含 `budget_receipt_digest`，验证者交叉核验 | `INVALID` |
| 6. 旧 config snapshot 被新配置误用 | 当前 config_snapshot_id 只在 DB/本地 digest 中 | 签名覆盖 snapshot；验证者按可信 registry 解析/承诺校验，不接受未知 snapshot | `INCOMPLETE` 或 `INVALID` |
| 7. Allocation 凭证与 Execution Receipt 不匹配 | 当前 ExecutionReceipt 无相关字段 | v3 ExecutionReceipt 含 `allocation_receipt_digest`；验证者核对 | `INVALID` |
| 8. Journal 合法 ExecutionReceipt 与错误 AllocationReceipt 拼接 | Journal 不验证 Allocation | 从 signed ExecutionReceipt 取 `allocation_receipt_digest`，与 provided AllocationReceipt 比对；若 envelope v2 扩展则再比对 envelope 字段 | `INVALID` |

所有检查在缺失必要凭证、公钥注册表或历史 snapshot 时输出 `INCOMPLETE` / `UNKNOWN`，不得输出 `VALID`。

---

## 10. 独立验证协议

### 10.1 输入

必需：

- Coordinator 公钥注册表（含 `coordinator_key_id`、历史 key、有效期）；
- Executor 公钥注册表；
- Journal 公钥 / checkpoint 信任根；
- BudgetReceipt；
- AllocationReceipt（方案 B）；
- ExecutionReceipt（v3，Allocation 模式）；
- Journal INTENT / RESULT entry + checkpoint；
- ToolCallBinding payload、Executor Authorization、Metering Attestation 或 D11 Transition Receipt（用于重算 D_E）；
- 可信 `config_snapshot_id → 配置或承诺` 注册表。

### 10.2 伪代码

```text
verify_allocation_execution(inputs):
    # 1. Journal 完整性
    if not journal.verify_integrity(): return INVALID
    intent  = signed_entry(op, "INTENT")
    result  = signed_entry(op, "RESULT")
    if intent is None or result is None: return INCOMPLETE
    if intent.operation_id != op or result.operation_id != op: return INVALID
    if intent.binding_digest != result.binding_digest: return INVALID
    if not verify_journal_signatures(intent, result): return INVALID

    # 2. 重算 D_E
    d_e = recompute_DE(binding, authorization_digest, quote_digest)
    if d_e is None: return INCOMPLETE

    # 3. Budget Receipt
    if not verify_budget_receipt_v1(budget, coordinator_key(budget.coordinator_key_id)):
        return INVALID
    if budget.operation_id != op: return INVALID
    if budget.request_digest != d_e: return INVALID

    # 4. Allocation Receipt
    if allocation is None: return INCOMPLETE
    if not verify_allocation_receipt_v1(allocation, coordinator_key(allocation.coordinator_key_id)):
        return INVALID
    if allocation.operation_id != op: return INVALID
    if allocation.request_digest != d_e: return INVALID
    if allocation.budget_receipt_digest != budget.receipt_digest: return INVALID
    if not trusted_snapshot_exists(allocation.config_snapshot_id): return INCOMPLETE
    if not relation_holds(allocation, snapshot): return INVALID
    if allocation.authority_binding_digest != recompute_authority_binding(allocation): return INVALID

    # 5. Execution Receipt
    if execution.receipt_version != 3: return INVALID
    if not verify_execution_receipt_v3(execution, executor_key(execution.executor_id)):
        return INVALID
    if execution.operation_id != op: return INVALID
    if execution.binding_digest != intent.binding_digest: return INVALID
    if execution.budget_receipt_digest != budget.receipt_digest: return INVALID
    if execution.allocation_receipt_digest != allocation.receipt_digest: return INVALID

    # 6. RESULT envelope
    if result.execution_receipt != execution: return INVALID
    if result.result != execution.payload.result: return INVALID
    if result_digest(execution.payload.result) != execution.payload.result_digest: return INVALID

    return VALID
```

输出语义：

- `VALID`：所有签名、字段、摘要、快照关系与 Journal 状态一致；
- `INVALID`：存在明确字段冲突或签名失败；
- `INCOMPLETE`：缺少必要凭证、注册表或历史 snapshot；
- `UNKNOWN`：验证所需服务不可达或注册表状态不确定，不能判定真假。

---

## 11. 兼容性与迁移建议

| 组件 | 影响 | 建议 |
| --- | --- | --- |
| Budget Receipt v1 | B 方案不改字段/签名 | 保持 v1；普通 D10 完全兼容 |
| Execution Receipt v1/v2 | v1/v2 无 Allocation 摘要 | 新增 v3；普通 D10/E1 非 Allocation 仍用 v2；严格禁止 v2 冒充 Allocation v3 |
| E1 D_E | 不改公式 | 继续把 D_E 作为两个 Receipt 的 `request_digest` |
| D11 Transition Receipt | 不需要改字段 | 继续验证原 operation/binding/quote；D_E 绑定由 Receipt 层承担 |
| Journal INTENT/RESULT | 最小方案不改 envelope；强方案扩展 v2 envelope | 最小方案从 signed ExecutionReceipt v3 取 allocation digest；若需 INTENT 时验证 Allocation，新增版本化 envelope 字段 |
| Journal Receipt Validator | 当前强制 v2 | 按模式接受 v2/v3；v3 强制 `allocation_receipt_digest` 一致；不得降级接受 |
| 普通 D10 Admission | 不受影响 | 不产 AllocationReceipt |
| E1 Allocation Admission | 需返回并处理双凭证 | Client/Adapter/E1 Runtime 传递双凭证；失败仍 fail closed |
| Coordinator DB | 需新增 AllocationReceipt 持久化 | 与 Intent 同事务；重试返回原始凭证 |
| 旧凭证 | v1/v2 历史仍可验证 | 保留解析器；新验证者不得把旧凭证升级解释为 VALID Allocation |

迁移顺序建议：先加凭证类型与验证器（只读兼容），再让 Coordinator 双写，再让 E1 Allocation 模式消费双凭证，最后升级 ExecutionReceipt/Journal 校验；每步保留旧路径并严格 fail closed。本阶段不实现迁移。

---

## 12. 信任模型与设计边界

攻击者能力：控制 Planner 输入与普通请求字段；重放已获得凭证；替换/拼接不同 Operation 的凭证；读取 Gateway 本地 cache；观察公开 Journal；不假设能伪造有效签名。

系统信任：

- 部署方 Allocation Authority 配置来源与 snapshot 注册；
- Coordinator 签名密钥及 key registry；
- Executor 签名密钥及 registry；
- Journal 签名密钥 / checkpoint 信任根；
- E1 Issuer 密钥、Metering Policy、Authorization 与 D11 Coordinator key table（保持现状）。

不得声称签名凭证证明外部副作用工具真实完成了业务动作。Executor 自签 Receipt 只证明“持有 Executor key 的主体签出了该 Receipt”；Journal 只证明“记录完整且按规则追加”。真实执行与恢复属于后续执行可信性问题。

---

## 13. 未验证事项与设计限制

- 未实现任何凭证、签名、验证器、DB schema、Journal envelope 或 Executor 改动。
- 未验证域分离签名方案在现有 canonical JSON 工具链中的具体实现细节。
- 未验证 key rotation 注册表与历史 snapshot 注册表的管理流程。
- 未测量额外签名/存储/验证开销；只做结构分析。
- 未验证 ZKP 电路或成本；C 仅给出设计条件。
- 未验证 Journal envelope v2 扩展与旧日志共存的具体迁移策略。
- 未验证跨库一致性、exactly-once、外部副作用真实性。
- 未检查 Rust D11 服务与 Journal client 传输层内部实现。

---

## 14. 最终决策与下一阶段边界

1. **推荐主方案：B。** 独立 Allocation Receipt 由 Coordinator 与 BudgetReceipt 同事务签发、签名、持久化；显式绑定 D_E、BudgetReceipt digest、配置快照与 Allocation 字段；ExecutionReceipt v3 和 Journal 校验后续承接其 digest。
2. **低复杂度基线：A。** 若下一阶段禁止新增凭证类型，可在 BudgetReceipt v2 中签名 Allocation 字段，但必须接受模式耦合与所有 Budget Receipt 验证点同步改造。
3. **ZKP：暂不引入。** 除非出现明确的字段隐藏需求；若引入，必须按 §7.2 定义具体证明关系，而不是仅因工具链可用。
4. **暂不解决：** 外部副作用真实性、跨库原子性、exactly-once、Release/Reclaim/Compensation、key rotation 管理流程、ZKP 成本。
5. **下一阶段实现范围建议：** 只做 B 的凭证层最小闭环——Coordinator 同事务签发并持久化 AllocationReceipt；Client/Adapter 验证双 Receipt；E1 Allocation 模式携带双 Receipt；新增独立验证器。ExecutionReceipt v3 与 Journal envelope 扩展应拆为后续独立阶段，避免重演一次性大改。

本报告不宣称 Journal × Allocation 集成已完成，不宣称跨库原子性或 exactly-once，不宣称任何 ZKP 安全性质已经实现。


---

## 15. B1-4.3 实现边界与验证结果

### 15.1 实现范围

B1-4.3 按方案 B 落地第一期凭证层，但没有扩大到 ExecutionReceipt v3、Journal envelope 或 Rust 侧：

| 文件 | 变更 |
| --- | --- |
| `src/online_budget/allocation_receipts.py` | 新增独立 `AllocationReceipt`；严格字段集、规范化序列化、独立签名域、签名/验证状态 `VALID/INVALID/INCOMPLETE/UNKNOWN` |
| `src/online_budget/coordinator.py` | `consume_with_allocation()` 改为返回双凭证；新增 `allocation_receipts` 表；Budget Receipt 与 Allocation Receipt 在同一个 `BEGIN IMMEDIATE` 事务中写入；启动时完整性检查纳入新表 |
| `src/online_budget/http_api.py` | `/v1/allocation/consume` 返回 `budget_receipt` 与 `allocation_receipt` |
| `src/online_budget/client.py` | 解析双凭证、独立验证 BudgetReceipt 和 AllocationReceipt；“可信 Coordinator key-id 映射”由调用方显式提供 |
| `src/online_budget/adapter.py` | Gateway 本地缓存独立凭证；缓存只做幂等与冲突检测，不替代签名验证；新增 `allocation_receipt_for_operation()` |
| `src/online_budget/e1_runtime.py` | Allocation 分支在 D11 之前独立验证 AllocationReceipt；普通 D10 分支不改变 |
| `tests/test_allocation_receipt.py` | 7 项纯凭证层测试：无数据库、无 HTTP、无 Coordinator |
| `tests/test_online_coordinator_allocation.py` | 6 项新增测试：签名/绑定、幂等、篡改、交叉绑定、事务回滚、未知 key/缺失输入 |
| `tests/test_online_coordinator_allocation_http.py` | HTTP 双凭证响应断言 |
| `tests/test_e1_runtime.py` | 既有 B1-4.1 9 项测试显式提供可信 key-id 映射；行为断言不变 |

### 15.2 性质与边界

已实现：

1. Allocation Receipt 的 Ed25519 签名覆盖 §6.1 的全部字段，并使用独立域 `agent-coordinator-allocation-receipt-v1`。
2. `budget_receipt_digest` 把独立凭证与同事务 BudgetReceipt v1 交叉绑定；`request_digest` 保持 E1 原始 D_E。
3. Coordinator 对同一 `operation_id` 的重试返回原始双凭证，不重新签名。
4. Allocation Receipt 写入失败会让整个 Operation/Budget Receipt/Intent/Allocation Receipt 事务回滚。
5. Client、Adapter、E1 Runtime 均独立验证凭证；未知 key-id 返回 `UNKNOWN`，缺失凭证返回 `INCOMPLETE`，字段或签名错误返回 `INVALID`，均不得解释为 `VALID`。
6. BudgetReceipt v1 字段集、普通 D10 consume、D11 原始字段、Journal INTENT/RESULT envelope 均不变。

未实现、不得对外声称：

- 没有新增 ExecutionReceipt v3，因此 ExecutionReceipt 尚未直接包含 `allocation_receipt_digest`；
- 没有 Journal envelope v2，因此 Journal 记录尚未直接承诺 Allocation Receipt；
- 没有 Rust / e1_service 改动；E1 集成测试仍因 `e1_service` 未构建而跳过 12 项；
- 没有引入 ZKP 或字段隐藏；Root/Scope/Amount 在凭证中公开；
- 没有跨数据库原子性、exactly-once 或外部副作用真实完成的声明。

### 15.3 测试证据

执行环境：Python 3.13，依赖 `cryptography 50.0.2`；发布仓源码与测试路径显式加入 `PYTHONPATH`；测试临时目录隔离。

| 测试集合 | 结果 |
| --- | --- |
| `test_allocation_receipt` | 7/7 PASS |
| `test_online_coordinator_allocation`（含 6 项 B1-4.3 新增测试） | 20/20 PASS |
| `test_online_coordinator_allocation_http` | 3/3 PASS |
| `test_online_coordinator` + `test_online_coordinator_adversarial` | 31/31 PASS |
| `test_e1_runtime` B1-4.1 Allocation 分支 | 9/9 PASS；另 12 项因 `e1_service` 未构建而 SKIP |

上述结果只说明 Python 侧凭证层、Coordinator/HTTP/Adapter/E1 Runtime 编排路径通过测试；不把协议 fake 描述为真实 Halo2 证明验证，不把 Journal 合法 ExecutionReceipt 描述为 Allocation 授权凭证。

### 15.4 阶段结论

B1-4.3 状态：**PASS（第一期凭证层实现完成）**。下一阶段若要把 Allocation Receipt 接入签名执行回执或 Journal envelope，必须另开阶段，重新定义版本、验证点与兼容性测试；本阶段不直接推进。
