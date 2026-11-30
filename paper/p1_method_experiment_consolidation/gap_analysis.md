# P1 — 证据缺口与最小必要补充实验

## 1. 结论先行

现有证据**可以支撑一篇范围明确的小论文**，但只能支撑以下定位：

> 一项关于 Agent-IAM 执行架构的边界与方法研究：证明 Desired-State 与 Command-Driven 的职责必须分离，并在本地原型中验证 Hybrid 的执行边界、审批生命周期与实例级证据保留。

现有证据**不能**支撑以下更强的论文主张：

- 三种架构已在公平协议下完成全面比较；
- Hybrid 在所有指标上优于 Command-Driven 或 Desired-State；
- 系统具有生产级安全性、形式化保证、跨系统原子性或真实 SCIM 部署有效性；
- ZKP/Halo2/Groth16 是该结论的必要组成部分。

如果论文要声称“Hybrid 相比另外两种架构有可测量的综合优势”，则至少需要补做一个三臂公平实验 M1。若论文定位为架构边界与证据方法研究，当前证据已足够开始组织初稿，但必须在论文中明确写出三臂比较尚未完成。

## 2. 现有证据分层

### 2.1 已被实验验证

- E.1 / E.1.1 / E.1.1.1：Provider 本地原子提交、请求幂等、响应丢失恢复、Provider 事件签名与语义绑定、审批撤销/消费线性化、Receipt/Journal 交叉绑定。
- E.2：Command-Driven 与 Desired-State 在 5 类场景、每类 30 个独立配对样本上的因果指标差异。
- E.2.1：目标已满足跳过不消费审批；ETag 漂移后旧审批拒绝；当前 ETag 重新授权成功。
- E.3：Hybrid 源码边界审计与 H1–H4 运行时调用栈；所有目标 mutation 经 Command Executor；Provider evidence 在 Hybrid 路径中被验证。

### 2.2 仅有测试支持

- E.1.1.1 的 20 轮 revoke/consume 竞态：是同一测试内的重复轮次，不是独立架构样本。
- E.3 的 H1–H4：每场景单次端到端个案，用于边界验证，不是统计样本。
- 扩展 pytest 全绿：说明测试套件在当前 Windows 模拟器环境下可执行，不代表实验独立性。

### 2.3 尚未验证

- Hybrid 在 E.2 同等 30 样本协议下的表现；
- 三架构在相同初始状态、授权模型、故障模型和指标口径下的完整对比；
- Hybrid 的延迟、吞吐或资源成本；
- 真实 SCIM Provider、多租户、跨进程崩溃恢复、生产部署；
- 形式化 soundness、匿名性、隐私性或 ZKP 必要性。

## 3. 公平比较审查

### 3.1 三架构是否使用相同初始状态？

- E.2 的 Command 与 Desired-State 是配对样本：是，相同初始成员、ETag、请求基线和故障注入。
- E.3 的 Hybrid 场景使用相同模拟器组件，但不是 E.2 配对样本重放：不能算同一协议下的三臂比较。

结论：两臂公平，三臂不公平。

### 3.2 是否使用相同授权和 Provider 故障模型？

- Command 与 Desired-State：是，共享 `SignedApproval`、`ProviderSimulator`、`FaultSpec`。
- Hybrid：复用同一套机制，但 H3 的恢复流程显式使用 Command Executor 重试，H1/H4 是边界个案，不是 E.2 的完整故障矩阵。

结论：机制相同，实验协议不同。

### 3.3 是否覆盖相同操作场景？

E.2 覆盖：

- `TARGET_SATISFIED`
- `NORMAL_ADD`
- `RESPONSE_LOST`
- `PRECOMMIT_CRASH`
- `ETAG_CHANGED`

E.3 覆盖：

- H1 目标已满足；
- H2 正常 AddMember；
- H3 响应丢失；
- H4 ETag 漂移与旧审批。

缺少 Hybrid 的 `PRECOMMIT_CRASH` 配对场景，且 E.3 每场景只有单次运行。

结论：场景高度重叠但不完全相同。

### 3.4 是否测量相同因果指标？

E.2 测量：

- `target_satisfied`
- `approval_caused_mutation`
- `provider_dispatch`
- `state_mutation`
- `journal_intent`
- `journal_result`
- `approval_consumed`
- `recovery_success`
- 但 **未测量** `provider_evidence` 的验签与语义绑定。

E.3 测量完整七类加 `approval_caused_mutation`，且有 Provider evidence 验证。

结论：指标集合不完全一致，不能直接合成三列表。

### 3.5 是否存在某架构天然不适用的指标？

存在，必须显式说明：

- Desired-State 在目标已满足时没有 dispatch、没有 Journal RESULT，这是设计结果，不是缺失数据；
- “恢复原 Journal RESULT”不适用于仅做状态观察的 Desired-State 路径；
- Command-Driven 在目标已满足时仍会产生 NO_CHANGE 结果和 Journal 1/1，这是实例级执行的代价；
- Hybrid 的核心指标是“是否绕过 Command Executor”，不是单纯最终状态正确。

### 3.6 哪些比较可以直接使用现有数据？

可以直接使用：

1. E.2 中 Command vs Desired-State 的 30 样本配对比较；
2. E.2.1 中目标满足跳过、ETag 漂移、重新授权的生命周期个案；
3. E.3 中 Hybrid 边界是否成立的源码与调用栈证据；
4. E.1–E.1.1.1 中命令路径组件能力证据。

### 3.7 哪些比较必须补做实验？

必须补做：

1. Hybrid 在 E.2 五个场景下的 30 样本配对数据；
2. Hybrid 与 Command/Desired 在相同指标口径下的 Provider evidence 测量；
3. 如果论文报告成本，还必须在同一协议下测延迟与资源，而不是复用 E.2 的本地微基准。

## 4. 最小必要补充实验清单

### M1（必要）：三臂公平比较

名称建议：`S5.2-E.4` 或 `P2-three-way-fair-comparison`。

目标：回答“Hybrid 是否在保留 Desired-State 目标管理能力的同时，保留 Command-Driven 的实例级证据与恢复能力”。

设计：

- 复用 E.2 harness、ProviderSimulator、ApprovalAuthority、FaultSpec；
- 三臂：`COMMAND`、`DESIRED`、`HYBRID`；
- 五个 E.2 场景全部覆盖；
- 每臂每场景 30 个独立样本；
- 总记录数：5 × 3 × 30 = 450；
- 样本单位：一个架构 × 一个场景 × 一个独立试验。450 表示 450 个架构试验样本，不把阶段记录数误称为独立样本数；
- ETag 场景包含旧审批尝试和重新授权子阶段；两者归属同一试验样本，重新授权结果作为子阶段字段记录，不额外增加独立样本数，也不解释为原操作恢复成功；
- 指标至少包含：
  - `target_satisfied`
  - `approval_consumed`
  - `approval_caused_mutation`
  - `provider_dispatch`
  - `state_mutation`
  - `journal_intent`
  - `journal_result`
  - `provider_evidence`
  - `recovery_outcome`
  - `duplicate_mutation`

Hybrid 臂应直接使用 E.3 验证过的现有组件，不新增架构：Reconciler 观察/构造请求，Command Executor 统一执行和留证。

该实验不需要：

- 新 Provider 类型；
- 新授权协议；
- ZKP/Halo2/Groth16；
- 真实 SCIM 部署；
- 大规模性能基准。

### M2（可选，取决于论文主张）：成本测量

如果论文声称 Hybrid 有成本优势或代价可控，需在 M1 同一协议下记录：

- 端到端本地处理时间；
- dispatch 次数；
- Journal 写入次数；
- Provider evidence 验证次数；
- 失败/恢复路径额外调用数。

只报告模拟器微基准，不写生产性能。

### M3（不建议进入本文范围）：外部有效性实验

真实 SCIM、跨进程崩溃、多租户、网络分区、分布式账本或 ZKP 隐私实验都属于未来工作，不应在本文范围内展开。

## 5. 对论文结构的建议

可以开始组织初稿，但建议按以下顺序：

1. 引言：Agent 高影响 IAM 变更的审批—执行边界问题；
2. 背景与相关工作：审批绑定、Desired-State 协调、实例级审计；
3. 方法：三种架构、Hybrid 边界、指标和信任模型；
4. 已有结果：
   - E.1–E.1.1.1 组件能力；
   - E.2 两臂公平比较；
   - E.2.1 生命周期；
   - E.3 Hybrid 边界；
5. 限制：三臂公平比较未完成、模拟器边界、无 ZKP/无生产声明；
6. 若完成 M1，再增加三臂结果与讨论。

若 M1 尚未完成，论文标题和摘要中不要出现“fair comparison of three architectures”或“Hybrid outperforms”等表述。
