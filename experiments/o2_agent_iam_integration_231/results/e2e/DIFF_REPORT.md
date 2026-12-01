# P2.3.2.3 → P2.3.2.3.1 差异报告

| 项目 | P2.3.2.3 原状态 | P2.3.2.3.1 闭合后 |
|---|---|---|
| 代码位置 | `experiments/o2_agent_iam_integration/` | 新增 `experiments/o2_agent_iam_integration_231/`，原目录不动 |
| Verifier-facing Anchor schema | `zk-iam-ac1-o2-anchor-v1`，schema 1 | `zk-iam-ac1-o2-anchor-v231`，schema 2 |
| `credential_id` | 在 Ac1Anchor 中，普通 Verifier 可见 | 从 Verifier-facing Anchor 移除 |
| `credential_digest` | 在 Ac1Anchor 中，普通 Verifier 可见 | 从 Verifier-facing Anchor 移除 |
| Credential 验证位置 | Anchor Issuer 内部验证，但引用随 Anchor 暴露 | Anchor Issuer 内部仍验证签名、上下文、有效期、Approval 绑定；结果不进入 Verifier-facing Anchor |
| Anchor 完整性 | 原 Ac1Anchor 签名 | 先在内部验证完整 Anchor，再对最小化 Anchor 用同一 Issuer 密钥重新签名 |
| Verifier gate | `verify_anchor()` 接受旧结构 | `verify_sanitized_anchor()` 接受 schema 2 结构，保留签名、时间、public inputs、执行标签检查 |
| Groth16 relation | O2，`p2-3-2-2-b-ac1-identity-direct-v1` | 未改，仍是同一 relation 与同一 VK/PK 边界 |
| Nullifier consume | Groth16 Verify 后消费 | 未改，顺序仍为 Anchor → 标签 → Groth16 Verify → Nullifier Consume |
| ProviderEvent / Journal / Receipt | 原实现 | 未改，仍复用冻结实现 |
| E2E-08b | 构造签名有效但 nullifier 不同的 LinkRecord，只比较字段差异并记 PASS | 篡改并重签后写入测试 Journal RESULT，调用真实 `recover()`，断言 `ExecutionLinkRecord nullifier mismatch` |
| E2E-08c | 无 | 新增 `op_digest` 重签篡改 → `recover()` 拒绝 |
| E2E-08d | 正常恢复隐含在其他用例 | 显式记录正常 `recover()` 成功 |
| E2E-12 | 禁止字段集合未包含 `credential_id`/`credential_digest` | 扩充到稳定 Credential 标识、身份字段、Credential/私有 witness 对象与字段 |
| E2E-12a | 无 | 同一 Credential、不同随机化材料签发两个 Anchor，检查标签不同且无稳定 Credential 标识 |
| E2E-12b | 无 | 注入原两个漏检字段，确认新检测机制会识别 |
| 测试总数 | 15 条记录 | 19 条记录，全部 PASS |

未发生变化：

- 不改 Groth16 电路、relation、setup、PK/VK；
- 不改 ProviderEvent schema；
- 不改 Journal / Receipt；
- 不改 P2.3.2.3 原始提交文件；
- 不改 A / B / B.1 / B.1.1 / P2.2 / P2.2.1 / P2.3.1 / R2.4。

诚实边界：本轮只验证已知稳定标识不再直接暴露，不证明形式化匿名性或不可关联性；只验证两类 LinkRecord 绑定篡改在恢复路径被拒绝，不声称生产级安全或覆盖所有攻击面。
