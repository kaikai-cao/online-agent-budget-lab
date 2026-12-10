## 第九章 结论

本文研究的问题，是在既有零知识授权关系保持不变的前提下，如何把密码学授权结果与运行时委托身份、当前有效性和执行效果证据连接起来，并在预算消费与工具分发部分失败时维持保守、可审计的执行语义。

对 RQ1，委托真实性由规范编码、域分离、父代理签名与"验签后才使用字段"的顺序共同保证；当前有效性由独立注册表在每次请求上重新判定，依据是签名、版本单调、新鲜度、密钥有效期与双级撤销。该机制不修改 R_auth、电路、Setup、验证密钥与 17 个公共输入布局，其成立依赖部署信任配置与注册表密钥的可信。

对 RQ2，运行时证明门在主机侧对 PI2、PI7、PI16 执行等值检查，把证明中的承诺与运行时身份记录对齐，且拒绝发生在预算之前。但这些检查是主机侧字节比较，不是电路约束；PI1 未接入运行时门，P-1 未证明。因此本文只声称"在明确标注的信任边界内完成了一致性检查"。

对 RQ3，本文把预算消费与工具分发拆分为独立的效果维度，分别以签名回执与分发意图为证据；只有满足七项严格条件的最终本地准入拒绝才判定为确认未分发；分发意图已提交而成功证据缺失时进入终态 UNKNOWN，且不自动重新分发。UNKNOWN 表达的是"系统不知道外部操作是否发生"，确认未分发也不证明预算未消费。由此，本文支持 at-most-once authorization and dispatch，不支持 exactly-once external effects。

实验方面，200 组配对样本显示委托路径相对直接路径的中位增量为 5.12185 ms，其中约 98% 来自准入预检；42 项攻击覆盖按六层证据等级报告，19 项真实 HTTP 拒绝用例的 Proof CLI 调用为 0；故障注入覆盖签名回执恢复、分发后证据丢失与严格限定的本地准入拒绝。这些结果支持工程可达性与语义判断，不支持生产性能或外部效果唯一性。

本文的局限同样明确：PI1 尚未接入，P-1 未证明，生产锚部署未执行，P-3 未冻结，仅支持单跳委托，且不存在 sink 侧幂等、去重或对账。

回到一个更一般的问题：在 Agent 安全系统中，密码学证明与运行时授权之间的边界应当划在哪里。本文的经验是，这条边界无法被消除，只能被显式化——哪些性质由电路保证，哪些由主机保证，哪些只能被记录为不确定。把这条边界写清楚，比声称它不存在更有价值。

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
