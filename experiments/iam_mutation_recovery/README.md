# S5.2-E.1 — Minimal IAM Mutation Testbed

本目录是 `online-agent-budget-lab` 的隔离实验模块，用于把已有 Journal、签名收据、幂等与恢复经验第一次用于远程 IAM 权限变更场景。

## 范围

第一版只模拟 SCIM Group membership 的两个操作：

- `AddMember(member_id, group_id)`
- `RemoveMember(member_id, group_id)`

实现两条路线：

1. **命令驱动执行**：某次 Signed Approval 对应的确切请求实例。
2. **目标状态协调**：最终成员关系是否满足 `MemberPresent` / `MemberAbsent`。

## 复用边界

直接复用：

- `online_budget.canonical`
- `online_budget.e1_encoding.canonical_digest`
- `online_budget.execution_receipts`
- `online_budget.journal.AuthorityJournal`（通过 JournalService 间接使用）
- `online_budget.journal_service.JournalService`
- `online_budget.journal_client.JournalClient`
- `online_budget.journal_ipc.InProcessChannel`
- `online_budget.journal_identity.CallerIdentity`

只参考、不直接调用其事务/门禁路径：

- `journal_backed_executor.JournalBackedExecutor`
- `execution_store.ExecutionStore.execute_once()`
- `tool_binding.ToolCallBinding`

关键约束：

- 不把远程 SCIM 调用塞入 `ExecutionStore.execute_once()` 的 SQLite 事务。
- 不伪造 D10/D11 预算凭证。
- Execution Receipt v2 中的预算相关 digest 字段只是结构占位，明确标为 `*_NOT_USED` / `NOT_APPLICABLE`。
- `InProcessChannel` 仅用于测试，不提供 OS 身份隔离。
- 不修改 `src/online_budget`，不修改 `agent-exec-binding-mvp`。

## Provider 语义

独立 SQLite Provider 持久化：

- `groups`
- `group_members`
- `request_records`
- `event_outbox`
- `decision_evidence`
- `event_inbox`

请求键作用域：

```text
provider_id + tenant_id + client_id + endpoint_scope + request_ref
```

处理规则：

```text
same request_ref + same digest     -> 返回原事务结果
same request_ref + different digest -> CONFLICT
different request_ref + same digest -> 新请求实例
```

Outcome：

```text
APPLIED / NO_CHANGE / CONFLICT / REJECTED / UNKNOWN
```

只有 `APPLIED` 生成 `STATE_CHANGE_SET`；其他终态生成 `DECISION_EVIDENCE`。

Provider 事件使用独立 Ed25519 密钥签名。签名事件是 Provider 签名事实，不是真实世界状态变化的密码学证明。

## 运行测试

在仓库根目录：

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) "src")
python -m unittest discover -s experiments/iam_mutation_recovery/tests -v
```

生成机器可读结果：

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) "src")
python -m experiments.iam_mutation_recovery.experiment_runner
```

输出：

```text
experiments/iam_mutation_recovery/results/first_fault_injection_run.json
experiments/iam_mutation_recovery/results/summary.md
```

## 不声称

- 不声称真实企业 SCIM Provider 部署；
- 不声称多节点生产服务；
- 不声称 Halo2/Groth16/ZKP；
- 不声称生产性能；
- 不声称 exactly-once；
- 不声称跨系统分布式原子事务；
- 不声称目标状态满足等同于某次审批导致状态变化。
