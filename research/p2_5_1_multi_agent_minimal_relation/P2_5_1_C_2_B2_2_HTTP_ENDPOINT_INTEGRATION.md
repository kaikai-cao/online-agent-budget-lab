# P2.5.1-C.2-B2-2 — HTTP Endpoint Integration 实施记录

## 1. 基线与范围

- 固定 BASE：`8652950e9467a594af89a64b669fabc3c199120d`
- 目标分支：`p2-5-1-c-2-b2-2-2-http-endpoint-integration`
- 本阶段只做 HTTP 集成：把已复核的 `ProofCliRunner` 接入 Gateway，实现 `POST /proofs/verify`。
- 未改 `web/proof_cli.py`、Rust CLI、电路、Anchor Store、Journal 或其他 HTTP endpoint 的业务语义。
- 未运行 Cargo、未运行真实 Rust 二进制、未运行全仓测试、未重复 B2-2.1 的 33 项测试。

## 2. 实际修改文件

修改：

- `web/server.py`：新增 `/proofs/verify` 路由、请求读取错误类型参数、服务依赖访问、非 GET/POST 方法拒绝。
- `web/errors.py`：新增 `MethodNotAllowed`（405）。
- `run_web.py`：启动时一次性从受控环境变量构造 `ProofCliRunner`，无效配置 fail closed 为未配置。

新增：

- `web/proof_service.py`：请求结构/字段格式校验、配置加载、统一结果映射与安全错误类型。
- `tests/test_web_proof_verify.py`：本阶段 Gateway API 定向测试。
- 本实施记录。

`web/spec/openapi.yaml` 与 `web/spec/DATA_MODEL.md` 经检查后保持不变，继续沿用 B2-2.0 冻结的 200/400/401/422/500/504 响应集合，不擅自扩展字段。

## 3. Gateway 调用链

`WebRequestHandler._handle("POST")`
→ 方法白名单检查（仅 GET/POST）
→ `_authenticate()`（现有 Bearer token 校验）
→ `_dispatch_post(["proofs", "verify"], request_id)`
→ `_verify_proof(request_id)`
→ `ProofServiceNotReady` 检查（runner 为 None 时 fail closed）
→ `_read_json(MalformedProofRequest)`
→ `validate_proof_verify_request(payload)`
→ `verify_with_runner(runner, payload, request_id)`
→ `ProofCliRunner.verify(payload, request_id)`
→ 语义结果/异常映射
→ `_send_json(200, ProofVerifyOutcome)` 或稳定 WebError。

认证发生在读取 body 和启动 CLI 之前；未认证请求不会调用 runner。

## 4. HTTP 映射

| 内部结果 | HTTP | 外部 code |
| --- | --- | --- |
| VALID | 200 | outcome=VALID |
| PROOF_INVALID | 200 | outcome=PROOF_INVALID |
| ROOT_UNTRUSTED | 200 | outcome=ROOT_UNTRUSTED |
| malformed JSON / 缺字段 / 格式错误 / `ProofCliInputError` | 400 | MALFORMED_REQUEST |
| 未认证 | 401 | UNAUTHORIZED |
| UNKNOWN_VK_SET | 422 | UNKNOWN_VK_SET |
| WIRE_ERROR | 500 | PROOF_RUNTIME_FAILURE |
| 子进程启动/执行/协议错误/配置无效 | 500 | PROOF_RUNTIME_FAILURE |
| 子进程 timeout | 504 | PROOF_RUNTIME_TIMEOUT |
| 非 GET/POST 方法 | 405 | METHOD_NOT_ALLOWED |

200 body 只含 `request_id`、`authorization_request_id`、`outcome`。`WIRE_ERROR` 与 `UNKNOWN_VK_SET` 保持独立语义，均不转为 `PROOF_INVALID`。timeout、进程崩溃和协议错误均不伪装成验证结论。

## 5. 配置与 Readiness

`run_web.py` 从以下环境变量一次性构造 runner：

- `WEB_PROOF_CLI_EXECUTABLE`
- `WEB_PROOF_CLI_CONFIG_DIR`
- `WEB_PROOF_CLI_STATE_DIR`
- `WEB_PROOF_CLI_SIGNER_PUBKEY_HEX`

四个值任一缺失或 `ProofCliConfig` 校验失败时，runner 为 None，服务不启动子进程；调用 `/proofs/verify` 返回 500 `PROOF_RUNTIME_FAILURE` 且 message 明确为 `proof verification service is not ready`。这是 B2-2.0 冻结配置加载失败映射的操作层表达，不扩展 `ProofVerifyOutcome` 或错误字段。其他 Gateway 路由不受影响。

## 6. 测试与静态检查

命令与结果：

- `python -m py_compile run_web.py web/server.py web/errors.py web/proof_service.py tests/test_web_proof_verify.py`：EXIT=0
- `python -m unittest discover -s tests -p "test_web_proof_verify.py"`：14/14 OK
- `python -m unittest discover -s tests -p "test_web_gateway.py"`：22/22 OK
- `python -m unittest discover -s tests -p "test_web_contract_alignment.py"`：14/14 OK

失败定位记录：首轮新 API 测试统一 500，根因为 handler 误用 `self.gateway.proof_runner`；已改为 `self.server.gateway.proof_runner`，修正后通过。契约测试首轮因 scratch 缺少 Rust 静态源而 ERROR，补齐 BASE 静态源后通过；未改测试断言或契约。

## 7. 敏感信息边界

测试覆盖并确认：proof bytes、signer key、stderr、原始 subprocess 异常文本和 Rust `failure_code` 不出现在 HTTP body。200 响应只含三个冻结字段；错误响应只含 `code/message/stage/request_id`。日志方法保持空实现，不输出请求体或敏感参数。

## 8. 未验证事项与风险

- 测试使用 fake runner；没有启动真实 Rust CLI，也没有生成真实证明。
- 未做生产部署、真实配置加载或 GitHub Actions CI 验证。
- 请求格式校验是 HTTP 前置边界，不替代 Rust Adapter 的 canonical wire 校验；wire 级错误仍按 500 `PROOF_RUNTIME_FAILURE` 处理。
- 未声称形式化安全、真实密码学验证或生产可用性。
