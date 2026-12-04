# B1-4.3-R1-R2 — Allocation Ledger & Key-ID Hardening 报告

## 1. 基线与交付信息

| 项目 | 内容 |
| --- | --- |
| Repository | `kaikai-cao/online-agent-budget-lab` |
| 本地发布仓库 | `D:\Research\_publish\online-agent-budget-lab` |
| BASE SHA | `6ff6fdd7ee6a5f1e9edd61711ea802d8593ce724` |
| BASE parent | `56748f239ebc12ec91e807c10c8c98f613297744` |
| 新分支 | `p2-5-1-c-2-b2-3-1-b1-4-3-r2-ledger-keyid-hardening` |
| 实现提交 | `35e5f0bfb151e0583b7de06182dd09fb4041d1d1` |
| 报告提交 | 自引用，无法写入自身；见最终答复 |
| 推送与三方 SHA 核验 | 报告提交后执行；结果见最终答复 |
| 状态 | PASS |

说明：任务包模板提到“两个实现提交”，这是 R1 的历史结构。R2 的目标 A（额度账本）与目标 B（key-id 信任）在同一批精确白名单内一次实现并提交；报告仍单独提交，且报告提交的 parent 等于实现提交 `35e5f0b...`，满足“实现与报告分离”的验收要求。

## 2. 只读门禁

修改前按任务包完成并记录：

1. `git rev-parse --show-toplevel` 返回 `D:/Research/_publish/online-agent-budget-lab`；当前分支为 R1 分支，HEAD 等于 BASE；
2. `git status --short --branch` 显示 clean；
3. `git cat-file -t BASE` 返回 `commit`，`git rev-parse BASE^{commit}` 等于指定 SHA；`git show --no-patch` 确认 parent 与 subject；
4. 目标分支本地与远端均不存在：`LOCAL_BRANCH_ABSENT` / `REMOTE_TRACKING_ABSENT`，`git ls-remote` 无输出；
5. R1 最终报告及 `coordinator.py`、`client.py`、`adapter.py`、`e1_runtime.py`、两份相关测试文件均在 BASE 树中可读；
6. `.git/AUTO_MERGE.lock` 为既有 0 字节文件，仅记录、不触碰；
7. `git fsck --connectivity-only --no-dangling` 通过。

门禁通过后从 BASE 创建独立 R2 分支。分支创建与提交时 Git 输出既有 `AUTO_MERGE.lock` 警告，但命令退出码为 0、HEAD 与分支状态正确；未删除、移动或清理该锁文件。未执行 reset、clean、gc、prune、amend、rebase 或 force push；原 R1 提交保持完整。

## 3. 文件变更清单

| 文件 | 变更与理由 |
| --- | --- |
| `src/online_budget/coordinator.py` | 在 `_allocation_ledger_ok()` 中恢复 Scope 额度账本不变量：以 `self.allocation_authority` 为唯一权威定义，核对 Scope 集合、capacity、root、owner、snapshot，并以持久化 Allocation Intent 求和校验 `allocated` 与 `allocated <= capacity`。 |
| `src/online_budget/client.py` | `trusted_allocation_keys_for()` 只返回部署方显式登记的 key-id→公钥映射；不再用 Receipt 自述 key-id 绑定固定公钥。 |
| `src/online_budget/e1_runtime.py` | `_verify_allocation_receipt_for_e1()` 只通过 Client 的严格 key resolver 获取映射；无 resolver 时传空映射，由真实验证返回 `UNKNOWN` 并转换为 `E1FailClosed`。 |
| `tests/test_online_coordinator_allocation.py` | 新增 7 项 Scope 账本守恒故障注入/累加测试（test_30–test_36）。 |
| `tests/test_e1_runtime.py` | 新增 5 项 key-id 显式信任测试；原有 R1 负向测试助手返回异常上下文，便于断言 UNKNOWN/INVALID。 |
| `tests/test_b1_2_agent_allocation_admission.py` | 该类是 B1-2 中实际进入 Allocation 模式的 Client 消费方测试；夹具增加显式 `coordinator_key_id` 与 `trusted_coordinator_keys`，使测试表达“部署方配置信任”而非“凭证自述信任”。普通 D10 测试的 Client 未改动。未改任何断言或业务语义。 |
| 本报告 | 独立记录 R2 实现、测试、边界与推送核验。 |

未修改 `adapter.py`：它对 `trusted_allocation_keys_for()` 的三处调用已经全部通过 Client 获取映射，Client 收紧后自动生效。未修改 `allocation_receipts.py` 的字段协议或签名域。

## 4. 目标 A：Scope 额度账本不变量

### 4.1 权威来源

预期值只来自 `self.allocation_authority`（部署方可信配置）与持久化 Allocation Intent；Allocation Receipt payload 不用于构造任何 expected 值。R1 已有的 Receipt / Operation / Budget Receipt / 签名 / 摘要交叉验证全部保留，未回退。

### 4.2 具体实现位置与逐项检查

全部位于 `src/online_budget/coordinator.py` 的 `_allocation_ledger_ok()`：

| 不变量 | 实现 |
| --- | --- |
| 数据库 Scope 集合与可信配置一致 | `scope_by_id` 与 `auth_scope_by_id` 均检查无重复，并要求键集合完全相等；未知 Scope 直接失败。 |
| `resource_root_id` 与可信配置一致 | 逐 Scope 比较 `row["resource_root_id"] == scope.resource_root_id`。 |
| `resource_owner_id` 与可信配置一致 | 从 `auth.root(scope.resource_root_id)` 取权威 owner，逐 Scope 比较；不用数据库自身或 Receipt 自述。 |
| `capacity` 与可信配置一致 | 用 `plain_int` 排除 bool/异常类型，要求正整数且等于 `scope.capacity`。 |
| `config_snapshot_id` 与当前可信配置一致 | 逐 Scope 与 `auth.config_snapshot_id` 比较；Intent 也做同样比较。 |
| `allocated` 为合法非负整数 | `plain_int` + `>= 0`，拒绝 bool 与字符串等异常类型。 |
| `allocated == Σ Intent.amount` | 遍历持久化 `allocation_intents`，按 `scope_id` 累加合法正整数 `amount`，最后逐 Scope 与存储 `allocated` 比较。 |
| `allocated <= capacity` | 在求和一致性后再比较存储 `allocated` 与存储 `capacity`；存储 capacity 已先被约束为等于可信 capacity。 |
| 无孤立/重复关联 | Intent 与 Receipt 的 `operation_id` 集合相等且各自无重复；每条 Receipt 反查 Intent、Operation、Budget Receipt 均存在。 |
| Root/Owner 不一致 | Intent 的 Root/Owner 与权威 `scope` / `auth.root()` 比较，不再与数据库 Scope 行互相自证。 |
| Receipt 交叉验证 | 仍用 Operation 的 D_E、Budget Receipt 的真实 digest、Intent 的权威字段与当前 Coordinator 配置构造 expected；验证签名、key-id、存储 `receipt_digest`。 |

任何不一致均返回 `False`，由既有 `assert_invariants()` 写入 `health='INDETERMINATE'`、`health_reason='allocation ledger invariant violation'` 并抛 `CoordinatorIndeterminate`。不自动修复、不重签、不删除记录。数据库约束未改动。

## 5. 目标 B：Allocation key-id 显式信任

### 5.1 信任路径

1. `OnlineBudgetClient.__init__()` 中的映射来自部署方参数：`trusted_coordinator_keys` 显式映射；`coordinator_key_id` 只作为该部署方固定公钥的标签写入映射，若与已有映射冲突则构造时抛错。该标签不来自 Receipt。
2. `trusted_allocation_keys_for()` 现在只返回 `self.trusted_coordinator_keys`。Receipt 中声明的 `coordinator_key_id` 仅用于查找，不能再建立或扩大信任；未配置映射时返回空映射。
3. Client 的 `consume_with_allocation()`、Adapter 的三处验证点、E1 的 `_verify_allocation_receipt_for_e1()` 均使用该 resolver。
4. 未知 key-id 返回 `AllocationReceiptVerification.UNKNOWN`；E1 将其转换为 `E1FailClosed("Allocation Receipt verification failed: UNKNOWN")`。伪造签名但复用已知 key-id 返回 `INVALID`。
5. 普通 B1-2 Allocation 测试夹具补上显式映射；普通 D10 / B1-2 非 Allocation 路径不要求任何 Allocation key-id 配置。

### 5.2 兼容性分析

修改前若 Client 只固定 Coordinator 公钥，Receipt 自述 key-id 会被绑定到该公钥。这在 R1 用于兼容旧调用方，但不符合本阶段“未知 key-id 必须 fail-closed”。收紧后：

- Allocation 模式（Client / Adapter / E1）未配置显式映射即 `UNKNOWN` / fail-closed；
- D10 普通消费只验证 Budget Receipt v1，不读取 Allocation key-id，保持兼容；
- B1-2 中进入 Allocation 模式的测试夹具改为显式配置，而非放宽生产逻辑。

## 6. Coordinator 故障注入测试

文件：`tests/test_online_coordinator_allocation.py`。每项使用独立临时 SQLite 数据库，真实执行 `assert_invariants()`，断言抛 `CoordinatorIndeterminate` 且 `inspect()` 的 health 为 `INDETERMINATE`；没有直接断言 `_allocation_ledger_ok()` 返回值，也没有 mock 验证函数。

| 测试 | 注入 | 结果 |
| --- | --- | --- |
| `test_30_r2_integrity_detects_scope_allocated_tampering` | Scope `allocated` 单独改为 7（Intent 总量 3） | PASS |
| `test_31_r2_integrity_detects_scope_capacity_tampering` | Scope `capacity` 单独改为 11（可信值 10） | PASS |
| `test_32_r2_integrity_detects_scope_resource_root_tampering` | Scope root 改为 `root-other` | PASS |
| `test_33_r2_integrity_detects_scope_resource_owner_tampering` | Scope owner 改为 `owner-other` | PASS |
| `test_34_r2_integrity_detects_scope_snapshot_tampering` | Scope snapshot 改为另一 sha256 值 | PASS |
| `test_35_r2_integrity_detects_scope_allocated_above_trusted_capacity` | 两笔各 5 的 Intent 后把 `allocated` 改为 11（超过可信 capacity 10） | PASS |
| `test_36_r2_multiple_intents_sum_matches_scope_allocated` | 两笔 Intent 3+4，检查 `allocated==7`、Intent 总量一致、检查通过 | PASS |

测试 35 同时触发“与 Intent 总量不一致”和“超过可信 capacity”两条检查；没有为了单独隔离后者而放宽其他不变量。

## 7. Client / E1 key-id 测试与真实组件覆盖

文件：`tests/test_e1_runtime.py`。除 `test_b143_r2_01` 为正常路径外，其余负向测试都经过真实 Coordinator + HTTP Server + Client + Adapter + E1 Runtime 链路：先由真实组件完成 Allocation consume 并缓存凭证，再在 Adapter 的凭证读取点替换返回值；没有 mock `verify_allocation_receipt()` 的返回状态。

| 测试 | 场景 | 结果 |
| --- | --- | --- |
| `test_b143_r2_01_explicit_mapping_accepts_valid_receipt` | 显式映射 + 正确 key-id，生成 PendingExecution 并进入 D11 fake bridge | PASS |
| `test_b143_r2_02_unconfigured_mapping_fails_closed_with_unknown` | 缓存凭证存在后清空显式映射，E1 报 UNKNOWN 并 fail-closed | PASS |
| `test_b143_r2_03_receipt_declared_key_id_does_not_create_trust` | 合法签名但 Receipt 自述 key-id 改为未配置值，报 UNKNOWN | PASS |
| `test_b143_r2_04_forged_signature_with_known_key_id_is_invalid` | 攻击者私钥签名、沿用已知 key-id，报 INVALID | PASS |
| `test_b143_r2_05_plain_d10_without_allocation_mapping_is_compatible` | 无 Allocation key-id 映射时普通 D10 正常通过 | PASS |

所有负向用例同时验证 `bridge.submit_calls == []`、无 `PendingExecution`、无普通 `consume_for_grant()` 回退。`_run_with_receipt_override()` 还断言篡改前 Adapter 缓存中确有真实凭证，防止测试因“凭证本就不存在”而假通过。

## 8. 测试执行证据

环境：Windows / Python 3.13，显式设置 `PYTHONPATH` 指向发布仓 `src` 与 `tests`。按模块顺序执行，未运行无边界全仓 pytest、未运行 Cargo。

| 命令（省略公共 `PYTHONPATH=...` 前缀） | 结果 | 用时 |
| --- | --- | --- |
| `python -m unittest -v test_online_coordinator_allocation` | Ran 39 tests，OK | 5.403s |
| `python -m unittest test_allocation_receipt test_online_coordinator_allocation_http` | Ran 10 tests，OK | 0.479s |
| `python -m unittest test_e1_runtime` | Ran 36 tests，OK (skipped=12)，即 24 PASS / 12 SKIP | 6.794s |
| `python -m unittest test_b1_2_agent_allocation_admission` | Ran 8 tests，OK | 2.377s |
| `python -m unittest test_d10_tool_execution` | Ran 40 tests，OK | 10.974s |
| `python -m unittest test_online_coordinator test_online_coordinator_adversarial` | Ran 31 tests，OK | 11.133s |
| `python -m unittest test_e1_execution test_e1_system` | Ran 36 tests，OK (skipped=36) | 0.000s |

SKIP 原因：上述 48 项 SKIP 均为 `e1_service` 二进制未构建，与 B1-4.3 / R1 基线一致；本阶段未构建 Rust，也未把这些测试标记为 PASS。无失败、无错误、无超时；未弱化或删除任何断言。

## 9. Fake / Mock 与真实组件区分

- 真实组件：Coordinator 与真实临时 SQLite；Coordinator HTTP Server；OnlineBudgetClient；OnlineBudgetExecutionAdapter；E1 Runtime；Ed25519 真实签名与验证。
- 测试替身：E1 的 D11 bridge 是记录调用的 fake bridge（既有测试设施），用于证明拒绝路径不提交 D11；metering proof 是协议 fake proof，不代表真实 Halo2 证明。
- 故障注入：直接 UPDATE/DELETE 数据库记录，或在 Adapter 凭证读取点替换凭证对象；前者是真实账本篡改，后者是在真实验证链前注入篡改凭证，不替代验证逻辑。
- 未使用：对 `verify_allocation_receipt()`、`verify_budget_receipt()` 或 `E1FailClosed` 的 mock。

## 10. 未验证与不属于本阶段范围

未验证：真实 `e1_service` / Rust 侧行为、真实 Halo2 E2E、Journal × Allocation 绑定、ExecutionReceipt v3、Journal envelope v2、跨数据库原子性、exactly-once、崩溃恢复、ZKP 字段隐藏、Web 前端。

不属于本阶段：Allocation Receipt 字段协议与签名域、Budget Receipt v1、Execution Receipt v1/v2、Journal schema/INTENT/RESULT/Validator、D11 协议、Release/Reclaim/Compensation。本阶段未修改生产数据库约束。

## 11. 结论

Scope `allocated` 已由展示字段变为受可信配置和持久化 Intent 双重约束的不变量；Allocation key-id 的信任来自部署方显式配置，Receipt 自述不再建立信任。全部指定专项测试真实执行并通过，实现与报告分离提交，独立分支推送与三方 SHA 核验结果见最终答复。状态：**PASS**。
