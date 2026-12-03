# P2.5.1-C.2-B2-2.0 — Proof Verification Outcome Contract Freeze

## 1. 阶段定位

本阶段只冻结 `POST /proofs/verify` 的响应契约、HTTP 状态映射和对应静态契约测试，不实现 HTTP 路由、不调用 CLI、不修改 Rust Adapter、不修改 Python Gateway 实现，也不触碰 B2-1 已冻结提交。

固定基线：`f6172507f9a7e0455e485c0ab8c8e9f76b8400ae`。

本阶段要解决的问题不是“接口字段不够”，而是避免把尚未真实执行的检查伪装成验证结果。当前 Adapter 只能提供真实三证明验证与 C.1 root trust 结果；它没有生成 `proof_id`、没有持久化 `ProofBundle`，也没有执行完整系统八项 checks。

## 2. 裁决

### C1：采用精简同步验证结果

新增独立 schema `ProofVerifyOutcome`，只包含：

- `request_id`：UUID，必填；
- `authorization_request_id`：UUID，必填；
- `outcome`：必填枚举 `VALID` / `PROOF_INVALID` / `ROOT_UNTRUSTED`。

不包含：

- `proof_id`；
- 八项 checks；
- 未执行检查的 `false` 占位值；
- 未经验证的 trusted root commitment；
- Rust 内部 `Wire(...)` / `RootTrust(...)` / `ProofVerification(...)` 等 Debug 字符串。

`ProofVerifyOutcome` 是一次同步验证调用的结果，不代表持久化 `ProofBundle`。

### C2：正式声明 500 / 504

在 `/proofs/verify` 的 OpenAPI responses 中声明 500 `PROOF_RUNTIME_FAILURE` 与 504 `PROOF_RUNTIME_TIMEOUT`。二者都表示进程级故障或超时，不是验证结论，不能伪装成 `PROOF_INVALID` 或其他业务结果。

### C3：收紧 422 语义

422 只用于 `UNKNOWN_VK_SET` 这类请求前置条件错误。Proof Invalid 与 RootTrust failure 都通过 HTTP 200 的 `outcome` 表达，不再使用 422。

## 3. HTTP 映射

| 结果 | HTTP | 对外结果 |
| --- | --- | --- |
| 三证明验证与 root trust 成功 | 200 | `VALID` |
| 三证明验证失败 | 200 | `PROOF_INVALID` |
| RootTrust 失败 | 200 | `ROOT_UNTRUSTED` |
| Wire 格式错误 | 400 | `MALFORMED_REQUEST` |
| 未知 VK Set | 422 | `UNKNOWN_VK_SET` |
| 子进程崩溃、非法 stdout、配置加载失败 | 500 | `PROOF_RUNTIME_FAILURE` |
| 子进程超时 | 504 | `PROOF_RUNTIME_TIMEOUT` |
| 认证失败 | 401 | `UNAUTHORIZED` |

HTTP 200 只表示验证请求被正常处理，不代表验证通过。客户端必须读取 `outcome`。

## 4. 安全边界

- `ProofVerifyOutcome` 不暴露 Rust Debug `failure_code`。
- RootTrust 失败不得返回可信 root commitment。
- 不得从 `R_auth.PI[12]` 或调用方 public inputs 复制 commitment 作为已验证 root。
- 不修改 `ProofVerifyRequest`；调用方仍不能提交 VK、root commitment、actor、now/time 等字段。
- `request_id` 是 Gateway 关联元数据，不进入密码学请求 JSON。
- 外部错误响应只携带稳定 `code`、`message` 与可选 `request_id`，不携带内部栈或 Debug 字符串。

## 5. 保留的完整数据模型

继续保留：

- `ProofBundle`；
- `VerificationResult`；
- `VerificationStatus`；
- `OverallVerificationStatus`；
- `ProofStatus` / `AnchorStatus` / `RootMatchStatus`；
- 八项 checks。

`GET /proofs/{id}` 不属于本阶段，继续保持契约层定义，不代表已有实现。

## 6. 修改范围

本阶段仅修改：

1. `web/spec/DATA_MODEL.md`
2. `web/spec/openapi.yaml`
3. `tests/test_web_contract_alignment.py`
4. 本报告文件

未修改 Python Gateway、Rust Adapter、C.1、电路、验证器、public inputs、proof format 或 B2-1 CLI 协议。

## 7. 验证方式

只允许执行：

```bash
python -m unittest discover -s tests -p "test_web_contract_alignment.py"
git diff --check
```

不执行 Cargo test / build / clippy / fmt；不运行 Adapter 全量测试；不运行并发循环；不清理 target。

## 8. 限制

- 本阶段只冻结契约，不证明 HTTP 路由已经实现。
- 不声称生产可信配置已经部署；测试配置可调用不等于生产信任配置就绪。
- 不声称完整系统八项 checks 已执行；它们保留给未来真实实现。
- 本阶段没有获得 CI workflow run 证据，不声称 CI 通过。
