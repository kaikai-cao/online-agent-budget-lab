## 第九章 结论

本文研究的问题是：在既有零知识授权关系之上，如何为父—子 Agent 委托提供运行时约束，并在预算消费与工具分发部分失败时准确刻画系统所知。

围绕这一问题，本文给出的答案不在证明系统内部，而在其外围：由父代理签名的 ParentDelegation 信封承载子代理承诺、作用域、成本上限、工具白名单与时效；独立的 Parent Key Registry 提供父密钥的当前版本与撤销状态；运行时以固定顺序执行准入预检，先验证委托、再验证身份与作用域；运行时证明门在主机侧对 PI2、PI7、PI16 执行等值检查，把证明中的承诺与运行时记录对齐，而不改变电路。

在失败语义上，本文把预算消费与工具分发拆分为两个独立维度。预算以签名回执为准，分发以意图与一次性能力为准。只有满足严格证据绑定的最终本地准入拒绝才被判定为确认未分发；分发意图已提交而成功证据缺失时，系统进入终态 UNKNOWN，且不自动重新分发。这一设计承认了一个基本事实：本地状态不能替代外部观测。

实验方面，配对测量显示委托路径相对直接路径的中位增量为 5.12185 ms，其中约 98% 来自准入预检；42 项攻击覆盖用例按六类证据等级分层统计；故障注入实验覆盖签名回执恢复、分发后证据丢失与严格限定的本地准入拒绝。这些结果支持工程层面的可达性判断，不支持生产性能或外部效果唯一性的结论。

本文的局限同样明确：PI1 尚未接入运行时门，P-1 的作用域等价性尚未证明，生产锚部署尚未执行，P-3 的标签映射尚未冻结，仅支持单跳委托，且不存在 sink 侧的幂等、去重或对账机制。

由此回到一个更一般的问题：在 Agent 安全系统中，密码学证明与运行时授权之间的边界应当划在哪里。本文的经验是，这条边界无法被消除，只能被显式化——哪些性质由电路保证，哪些由主机保证，哪些只能被记录为不确定。把这条边界写清楚，比声称它不存在更有价值。

## 参考文献

[R1] M. Llambí-Morillas, D. Fernández-Fernández. Cryptographically verifiable authorization for autonomous AI agents: a falsifiable hypothesis and proof of concept. Frontiers in Computer Science, vol. 8, 2026. DOI: 10.3389/fcomp.2026.1966725.

[R3] S. Prakash. Agent Identity Protocol (AIP): Verifiable Delegation for AI Agent Systems. IETF Internet-Draft, draft-prakash-aip-02, October 2026.

[R4] X. Yu, H. Geng, X. Zeng, W. Knottenbelt. SUDP: Secret-Use Delegation Protocol for Agentic Systems. arXiv:2604.24920, 2026.

[R5] M. Sun, J. Lai, W. Wu, Y. Yang, C.-K. Chu, R. H. Deng. How to Securely Delegate and Revoke Partial Authorization Credentials. IEEE Transactions on Dependable and Secure Computing, vol. 22, no. 2, pp. 979–996, 2025. DOI: 10.1109/TDSC.2024.3424520.

[R6] M. Rosenberg, J. White, C. Garman, I. Miers. zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure. IEEE Symposium on Security and Privacy (S&P), 2023. DOI: 10.1109/SP46215.2023.10179430.

[R7] T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, D. Song. Progent: Securing AI Agents with Privilege Control. arXiv:2504.11703, 2025.

[R8] G. Singh, V. K. Madisetti. MCP-Secure: A Runtime Access Control Layer for Privilege-Aware LLM Agent Tooling. IEEE Open Journal of the Computer Society, vol. 7, pp. 504–513, 2026. DOI: 10.1109/OJCS.2026.3664314.

[R9] L. Fan, Z. Li, Y. Tian, Y. Wang, R. Li, X. Wang. The Granularity Mismatch in Agent Security: Argument-Level Provenance Solves Enforcement and Isolates the LLM Reasoning Bottleneck. arXiv:2605.11039, 2026. DOI: 10.48550/arXiv.2605.11039.

[R10] E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, F. Tramèr. Defeating Prompt Injections by Design. arXiv:2503.18813, v2, 2025.

[R11] J. Xu, L. Fan, Z. Wang, X. Li, H. Liu. Beyond Single-Use Tokens: Durable Authorization State for Replay-Resistant LLM Agent Actions. arXiv:2608.01710, 2026.

[R12] S. Xu. Idempotency Is Not Recovery: A Fault-Injection Study of Language-Model Agent Tool Actions. arXiv:2611.23353, 2026.

[R13] M. A. Elmasry. Authorization assurance for tool-using LLM agents: a structured review of enforcement semantics and effect-level security evidence. International Journal of Information Security, 2026. DOI: 10.1007/s10207-026-01343-w.

[R14] M. Costa, B. Köpf, A. Kolluri, A. Paverd, M. Russinovich, A. Salem, S. Tople, L. Wutschitz, S. Zanella-Béguelin. Securing AI Agents with Information-Flow Control. arXiv:2505.23643, v2, 2025.

R2（Lineage）保持未决（REFERENCE_UNRESOLVED）：未检索到可核验的公开记录，仅在表 1 中保留未决行，不列入参考文献表。
