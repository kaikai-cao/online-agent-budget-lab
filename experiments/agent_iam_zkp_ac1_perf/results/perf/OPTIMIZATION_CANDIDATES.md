# P2.3.2.2-B — Optimization Candidate Comparison

本文件只比较候选，不改变 A 阶段冻结 relation。最多两个候选进入独立实验：O1、O2。O3 仅记录设计理由，不实现。

| ID | 思路 | 安全影响分析 | 实验状态 | 结果 | 决定 |
|---|---|---|---|---|---|
| O1 `policy_poly` | 用 `(clearance-3)(clearance-4)(clearance-5)=0` 替代 bit decomposition，删除 `bit0/bit1/bit2` | 仍约束 `clearance∈{3,4,5}`；其余承诺、请求绑定、nullifier 不变 | 已实现并测量 | `8850→8845` constraints（`-0.06%`）；prove 中位数 `1858→1814 ms`（`-2.37%`）；安全回归通过 | `REJECT_AS_PRIMARY_OPTIMIZATION`：收益过小，不能解释为稳定降本 |
| O2 `identity_direct` | 将五个身份字段和 `identity_blinding` 直接吸收进 `ad`，移除单独 `identity_commit` Poseidon | 身份仍是私有 witness，仍进入公开 `approval_tag`；成员、策略、授权范围、请求、nullifier 回归均通过 | 已实现并测量 | `8850→8455` constraints（`-4.46%`）；prove 中位数 `1858→1765 ms`（`-5.01%`）；PK 减少 `94,800 B`；安全回归和跨密钥通过 | `CANDIDATE_FOR_NEXT_REVIEW`：仅作为后续审查候选，不接生产 |
| O3 `static_context_in_setup` | 将 tenant/provider/client 等固定上下文折入 setup 常量，减少 Poseidon 输入 | 会把部署配置写入 relation 信任面；改变 A 阶段模型和密钥复用边界；可能引入跨部署语义混淆 | 未实验 | 无 | `DEFERRED`：本阶段不扩大信任假设 |

PK 差值以 `benchmark_summary.csv` 为准：`2,914,464 - 2,819,664 = 94,800 B`。所有正式数值以 CSV 与 SHA256 清单为准。
