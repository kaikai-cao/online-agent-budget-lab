# P2.3.2.3.1 — Verifier Credential Metadata Privacy & LinkRecord Binding Test Closure

## 1. 范围与冻结边界

- 仓库：`kaikai-cao/online-agent-budget-lab`
- 父提交：`1b2827973950a75601f8814d8fcdbe5c669ebe13`（P2.3.2.3）
- 分支：`p2-3-2-3-1-verifier-metadata-and-link-binding`
- worktree：`D:\Research\online-agent-budget-lab-p2-3-2-3-1-verifier-metadata-and-link-binding`
- 新增目录：`experiments/o2_agent_iam_integration_231/`

本阶段只新增独立目录中的 CLI、Python 适配层、E2E runner、报告、测试和证据。未修改：

- P2.3.2.3 原始 `experiments/o2_agent_iam_integration/` 文件；
- A / B / B.1 / B.1.1；
- P2.2 / P2.2.1 / P2.3.1；
- ProviderEvent / Journal / Receipt；
- R2.4 相关目录。

## 2. 任务 A：Verifier-facing Credential 元数据闭合

### 2.1 检查结果

`credential_id` 与 `credential_digest` 均不是普通 Verifier 验证 Anchor、Groth16 proof 或执行标签所必需：

- `credential_id` 由 `attrcred:{approval_digest}` 确定性构造；
- `credential_digest` 是去除 signature 后 Credential 的稳定摘要；
- 原 Verifier 路径只使用 issuer/key id、签名、有效期、public inputs 与随机化执行标签。

因此它们从 Verifier-facing Anchor 中移除，而不是用随机化凭据引用替代。

### 2.2 实现

新增 `SanitizedAnchor`（domain `zk-iam-ac1-o2-anchor-v231`，schema 2），字段中不再包含：

```text
credential_id
credential_digest
```

签发流程：

```text
完整 Approval + AA Credential + CredentialContext
  → 原 Ac1AnchorIssuer.issue_anchor() 内部验签/有效期/上下文/Approval 绑定
  → 对完整 Anchor 再次 verify_anchor()
  → 构造不含稳定 Credential 元数据的 SanitizedAnchor
  → 用同一 Anchor Issuer 密钥重新签名
```

普通 Verifier gate 使用 `verify_sanitized_anchor()`，验证：domain/schema、relation id、issuer/key id、Ed25519 签名、有效期、public inputs 对齐、执行标签格式与派生一致性，然后按原顺序执行 Groth16 Verify 与 Nullifier Consume。

### 2.3 新增/加强的测试

- E2E-12：扩充禁止字段集合，覆盖 `credential_id`、`credential_digest`、`subject_binding`、`approval_digest`、`request_ref`、`member_id`、`group_id`、`tenant_id`、Credential 与私有 witness 对象/字段。
- E2E-12a：同一 Credential、不同随机化材料连续签发两个 Anchor；两者 `approval_tag` 和 `anchor_tag` 不同，且均不含稳定 Credential 标识。
- E2E-12b：把原 P2.3.2.3 的两个漏检字段注入 verifier view，确认新检查机制会识别 `credential_id` 与 `credential_digest`。
- E2E-06b：Credential 签名篡改仍在 Anchor Issuer 内部被拒绝。
- E2E-06a：Anchor 签名篡改仍被拒绝。

本轮 E2E-12 结果：`forbidden_substrings=[]`、`forbidden_keys=[]`、payload 2465 bytes。

## 3. 任务 B：ExecutionLinkRecord 真实绑定测试闭合

### 3.1 原问题

P2.3.2.3 的 E2E-08b 只验证“可以构造一个签名有效但 nullifier 不同的 LinkRecord”，没有调用 `Ac1CommandExecutor.recover()`，因此没有证明恢复逻辑会拒绝它。

### 3.2 本阶段测试

E2E runner 现在会：

1. 正常授权、执行并写入 Journal RESULT；
2. 复制 LinkRecord，篡改 `nullifier` 或 `op_digest`；
3. 用真实 Executor 私钥重新签名；
4. 先确认 `verify_link_record()` 接受签名；
5. 把篡改 LinkRecord 写回测试用 Journal RESULT；
6. 调用真实 `recover()`；
7. 断言拒绝，并记录具体错误。

结果：

- E2E-08b：`ExecutionLinkRecord nullifier mismatch`
- E2E-08c：`ExecutionLinkRecord op_digest mismatch`
- E2E-08d：未篡改 LinkRecord 的正常 `recover()` 成功。

这验证了签名有效并不等于授权实例绑定有效；绑定检查发生在恢复路径，而不是只由签名字段集合检查承担。

## 4. 全量 E2E 结果

最终运行：`OVERALL=PASS`，19 条记录全部 PASS：

```text
E2E-01  合法 O2 授权与 IAM mutation
E2E-02  公共输入/证明替换
E2E-03a 旧关系证明提交 O2 验证器
E2E-03b O2 证明提交旧关系验证器
E2E-04  nullifier 重放
E2E-05  operation/target 修改
E2E-06a Anchor 签名篡改
E2E-06b Credential 签名篡改
E2E-07  ProviderEvent 篡改
E2E-08a LinkRecord 签名篡改
E2E-08b LinkRecord nullifier 重签篡改 → recover() 拒绝
E2E-08c LinkRecord op_digest 重签篡改 → recover() 拒绝
E2E-08d 正常 LinkRecord 恢复
E2E-09  Journal RESULT 篡改
E2E-10  Provider 响应丢失恢复
E2E-11  Receipt/RESULT 篡改
E2E-12  Verifier-view 隐私检查
E2E-12a 同一 Credential 多 Anchor 随机化与隐私
E2E-12b 原漏检字段检测回归
```

本轮性能记录：

- proof：192 B
- E2E-01 authorization：1455.8 ms
- E2E-01 execution：55.6 ms
- O2 prove：239 ms
- O2 verify：3 ms
- E2E-03 legacy prove：624.3 ms
- E2E-03 O2 prove：241 ms

这些是单次 runner 数据，不用于声称普遍性能优势。

## 5. 自检

- `cargo build --release`：通过
- `cargo fmt --check`：通过
- E2E：`OVERALL=PASS`
- SHA256 清单：按 Git blob 原始字节生成并核验
- 精确 `git add`，未使用 `git add -A`

## 6. 决策与边界

`P2_3_2_3_1_SCOPE=PASS`：两个窄范围闭合完成。

保持：

- `PAPER_GO=NO`
- `PRODUCTION_GO=NO`
- `FORMAL_PRIVACY_CLAIM_GO=NO`

不声称形式化匿名性、不可关联性、生产级安全或对所有 Credential 复用模式的绝对隐私。本阶段只证明：原发现的两个稳定 Verifier-facing 标识已不再直接暴露，且签名有效但绑定字段错误的 LinkRecord 会被真实恢复路径拒绝。

停止等待独立审查；不自动进入 PLONK/Halo2 对照、Groth16 微优化或新的安全设计范围。
