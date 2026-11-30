# P1 — Method & Experimental Evidence Consolidation

## 1. 阶段结论

P1 已完成 E.1–E.3 证据的统一方法定义、指标口径整理、原始证据追溯和公平比较审查。

核心判断：

> 现有证据可以支撑一篇范围明确的小论文，但不能支撑“三架构已经公平全面比较”或“Hybrid 全面优于另外两种架构”的更强主张。

建议：现在开始组织论文初稿；如果论文要保留三臂比较结论，则先补做 M1（三臂 30 样本公平实验），不重新设计系统。

## 2. 交付文件

- `method_definition.md`：研究问题、三架构定义、概念口径、信任边界、假设与范围。
- `metric_dictionary.json`：10 个核心指标的定义、单位、允许值、误用警告与归一化规则。
- `normalized_experiment_records.csv`：368 条归一化记录，保留来源、场景、样本类型和因果指标。
- `evidence_traceability.csv`：14 条结论—证据追溯，标注 `VERIFIED_BY_EXPERIMENT` / `NOT_VERIFIED`。
- `comparison_matrix.csv`：7 个关键比较问题，明确允许和禁止的推断。
- `gap_analysis.md`：证据缺口、公平比较审查、最小必要补充实验。
- `p1_summary.md`：本总结。
- `SHA256SUMS.txt`：以上文件完整性清单。

## 3. 归一化数据概览

| 阶段 | 行数 | 样本性质 |
|---|---:|---|
| E1 | 13 | 组件级故障场景 |
| E1.1 | 16 | 组件级证据/硬化场景 |
| E1.1.1 | 1 | 20 轮竞态聚合 + Receipt/Journal 交叉绑定 |
| E2 | 330 | 5 场景 × 11 记录类型 × 30 独立配对样本 |
| E2.1 | 3 | 单案例生命周期三阶段 |
| E3 | 5 | Hybrid H1–H4 边界验证记录 |

E2.1 的 `RUNNER_REPRODUCIBLE_COUNTS` 在 P1 中按 `EXPECTED_RECORD_COUNTS` 理解：只说明记录数符合预期，不证明完整可重复性。

## 4. 方法结论

三种架构已明确区分：

- **Command-Driven**：接收具体操作请求并执行，天然产生操作实例级证据。
- **Desired-State**：观察状态并推动目标满足，不天然产生审批消费、Journal RESULT 或因果归属证据。
- **Hybrid**：Desired-State 只观察/判断/构造请求，Command Executor 统一承担授权、执行、Journal 与 Provider evidence。

最重要的口径：

> `target_satisfied` 不等于本次审批成功执行，更不等于本次审批导致了状态变化。

因此所有表格都分别记录：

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

缺失数据统一使用 `NOT_MEASURED`，不填零。

## 5. 公平比较审查结论

现有公平比较只成立于两臂：

- E.2 对 Command-Driven 与 Desired-State 使用相同初始状态、审批模型、Provider 故障模型和 30 样本配对协议；
- E.3 对 Hybrid 只做单次场景边界验证，不是 E.2 协议下的第三臂；
- E.2 未测量 Provider evidence 验签与语义绑定；
- E.3 未覆盖 E.2 的 `PRECOMMIT_CRASH` 配对场景。

因此：

- 可以直接写：Command vs Desired-State 的 30 样本比较结果；
- 可以直接写：Hybrid 的执行边界与证据保留得到工程验证；
- 不可以直接写：三架构公平比较已完成；
- 不可以直接写：Hybrid 综合优于 Command 或 Desired-State。

## 6. 已验证、测试支持与未验证

### 已由实验验证

- Provider 本地原子提交、请求幂等、响应丢失恢复；
- Provider 事件签名与请求语义绑定；
- 审批撤销/消费线性化；
- Receipt/Journal 交叉绑定；
- Command vs Desired-State 的两臂 30 样本比较；
- 目标已满足跳过不消费审批；
- ETag 漂移后旧审批拒绝，重新授权成功；
- Hybrid 所有目标 mutation 经 Command Executor，Provider evidence 被验证。

### 仅有测试/边界支持

- E.1.1.1 的 20 轮竞态是重复试验，不是独立架构样本；
- E.3 H1–H4 每场景单次运行，用于证明边界，不用于统计推断。

### 尚未验证

- Hybrid 三臂公平比较；
- Hybrid 成本/性能优势；
- 真实 SCIM、多租户、跨进程崩溃恢复；
- 形式化安全、隐私、匿名性；
- ZKP/Halo2/Groth16 的必要性。

## 7. 下一阶段建议

建议进入论文初稿，但论文定位必须是：

> Agent IAM 高影响变更中的执行边界、审批生命周期与实例级证据架构研究。

若保留三臂比较主张，先做且只做一个必要补充实验：

**M1：三臂公平比较**

- 复用 E.2 harness 和 E.3 Hybrid 组件；
- 三臂：`COMMAND`、`DESIRED`、`HYBRID`；
- 五个 E.2 场景；
- 每臂每场景 30 个独立样本；
- 共 450 条记录；
- 样本单位明确为：一个架构 × 一个场景 × 一个独立试验；450 条指 450 个架构试验样本，不是阶段记录数；
- ETag 场景的旧审批尝试与重新授权是同一试验内的子阶段；重新授权不额外增加独立样本数，也不写成原操作恢复成功；
- 统一记录 P1 定义的十类指标；
- 不做新系统、不加 ZKP、不做生产部署。

如果不做 M1，论文中必须删除所有三臂统计比较和 Hybrid  superiority 类表述。

## 8. 边界声明

P1 是研究与证据整理阶段，不修改 `src/online_budget`，不修改 E.1–E.3 实验文件。所有结论只适用于本地模拟器与已冻结原型，不代表生产环境结果，也不声称形式化安全或密码学性质。

## 9. P1.1 归一化映射修正

独立审查发现两处仅影响归一化映射、不影响原始实验语义的问题，已在 P1.1 中修正：

- 30 条 `ETAG_CHANGED/COMMAND_ORIGINAL_APPROVAL` 记录的 `architecture` 由错误的 `DESIRED_STATE` 改为 `COMMAND_DRIVEN`；原始 E2 记录中的 `strategy=COMMAND_ORIGINAL_APPROVAL` 未变。
- 30 条 `ETAG_CHANGED/DESIRED_REAUTHORIZED` 记录的 `recovery_outcome` 由错误的 `REJECTED_OR_CONFLICT` 改为 `NOT_APPLICABLE`，并在 `notes` 中说明这是重新授权后的新操作，不是原操作恢复，也不额外增加独立样本数。

修正后总记录数仍为 368；E.1–E.3 原始数据、冻结实验文件和 `src/online_budget` 均未修改。

## 10. SHA256 字节口径

`SHA256SUMS.txt` 以 Git 对象库中的 blob 原始字节为唯一基准，不以工作区文本重新编码后的字节为准。可复现的核验方式：

```bash
git cat-file blob HEAD:<path> | sha256sum
git rev-parse HEAD:<path>
```

本仓库启用 `core.autocrlf=true`。CSV 文件在工作区以 CRLF 写出，而 Git 提交对象按 LF 保存；早期清单按工作区字节计算，导致 3 个 CSV 的哈希与 blob 原始字节不一致。P1.1.1 只按 blob 原始字节重算清单，不改变任何数据文件内容。直接对工作区执行 `sha256sum -c` 可能因换行表示不同而不匹配，不能据此判定提交文件被改动。
