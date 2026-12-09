# Web-1A — First Runnable Web MVP

本目录是 `P2.5.1-C.2-A / Web-1A` 的独立 Web Gateway。它只实现 Agent、Delegation、Task 的记录创建与查询、基础审计和一个可操作的 Dashboard；不接入三证明验证、C.1 Trust Adapter、Allocation Ledger、Executor 或 Journal。

## 启动（Windows PowerShell）

```powershell
# 必须在环境变量中提供 Bearer Token；不要写入源码、数据库或日志
$env:WEB_GATEWAY_TOKEN = "<set-a-local-token>"
python .\run_web.py --host 127.0.0.1 --port 8080
```

浏览器打开 `http://127.0.0.1:8080/`，在页面顶部输入同一个 Token。Token 只保存在页面脚本内存中，不写入 URL、localStorage、sessionStorage、Cookie 或数据库。

可选环境变量：

- `WEB_DB_PATH`：SQLite 数据库路径，默认 `web/data/gateway.sqlite3`。
- `WEB_GATEWAY_ACTOR_ID`：审计 actor，默认 `local-web-operator`。
- `WEB_ROOT_TASK_COMMITMENT`：root task pin 的十六进制值；缺省为服务端固定常量。

服务默认且只允许绑定 loopback IP 字面量；非 loopback host 会在启动时被拒绝。旧 D9 Coordinator HTTP API 与 Journal 服务未被修改，也未被本服务代理。

## API

所有业务读写端点使用 Bearer Token；`/health` 和 Dashboard 静态资源不需要 Token。

- `GET /health`：Web Gateway 存活检查。
- `POST /agents`、`GET /agents`、`GET /agents/{id}`：Agent 创建、列表与按 ID 查询。
- `POST /delegations`、`GET /delegations`、`GET /delegations/{id}`：Delegation 创建、列表与按 ID 查询。
- `POST /tasks`、`GET /tasks`、`GET /tasks/{id}`：Task 创建、列表与按 ID 查询。
- `GET /audit`：审计事件列表。
- `POST /tasks/{id}/authorize`：执行真实授权链 `Root ID check -> Runtime Proof Gate -> 官方 Rust Proof CLI -> Coordinator 预算准入 -> Executor`，成功后写入 `audit_events`。请求体只允许 `arguments` 和 `proof_bundle`；Agent 身份、Root ID、成本、Grant 与 Gate 配置全部来自服务端 Runtime Profile（`WEB_RUNTIME_PROFILES`）。未配置 Runtime Service 时返回 `501 NOT_IMPLEMENTED`；证明或 Root 不一致返回 `403 EXECUTION_DENIED`，且不消费预算、不执行工具。
- `/proofs/*`、`/resources/*`、`/allocations/*`、`/executions/*`、`/journal*`、`/v1/*`：固定返回 `501 SERVICE_NOT_READY`；`/v1/*` 属于独立 D9 Coordinator 服务。

列表端点 `GET /agents`、`GET /delegations`、`GET /tasks` 是 Web-1A 为 Dashboard 提供的附加读取端点，不改变 C.0 OpenAPI 中已有字段语义。`GET /agents/{id}` 同样是为满足 by-id 验收而添加的附加端点。

所有写操作要求 `Idempotency-Key` 请求头；`X-Request-ID` 可选，缺省由服务端生成。错误响应包含稳定 `code` 与 `request_id`。

幂等隔离范围是服务端可信 `actor_id` + operation + `Idempotency-Key`；请求指纹覆盖 `actor + operation + payload`。`actor_id` 只来自 `WEB_GATEWAY_ACTOR_ID` 环境变量，不接受请求体、查询参数或前端字段。不同 actor 可以使用相同 operation 与 key；同一 actor 使用相同 operation、key 与 payload 重放返回首次创建结果；同一 actor 使用相同 operation、key 但不同 payload 返回 `409 IDEMPOTENCY_KEY_CONFLICT`。

## Runtime Profile

`WEB_RUNTIME_PROFILES` 指向服务端 JSON 文件（列表），每项绑定：Web Agent ID、Execution Grant subject、Executor ID、规范 Root ID、Scope ID、Resource ID、VK Set ID、成本、允许工具、Coordinator/Gateway 连接、Lease Grant、Execution Grant 模板、各类 Ed25519 密钥与数据库目录。Profile 只在服务端启动时加载，禁止写入 Agent CRUD 记录，也不接受请求方提供身份、Root、Scope、成本或 Grant。配置了 Profiles 但缺少官方 Proof CLI 配置时服务拒绝启动。

## Delegation 与 Task 的证明边界

- Delegation 的创建、列表与详情响应都给出 `record_created: true` 与 `cryptographic_authorization_verified: false`。这两个字段是 Web-1A 的只读响应投影，不是 SQLite 列：记录已存在即 `record_created=true`；Web-1A 不执行 Delegation 签名验证，因此 `cryptographic_authorization_verified` 恒为 `false`，不表示 R_auth 或任何 proof 已验证。
- `parent_credential_commitment` 是响应必填字段。若创建请求未提供该字段，Web-1A 生成 `P2_5_1_WEB1A_UNVERIFIED_PARENT_CREDENTIAL_REF_V1` 域下的确定性引用摘要；它不是已验证的 Credential commitment。调用方也可以显式提供外部系统计算的值，但 Web-1A 不验签。
- Task 的 `root_task_commitment`、`task_commitment`、`subtask_commitment`、`assignment_commitment` 是服务端记录级 SHA-256 摘要，用于记录闭合；它们不是 R_auth public input，也不是 Groth16 证明。
- 所有写操作记录审计事件，字段包含 actor、request_id、timestamp、operation、entity_id、result；不记录 Token、请求体或敏感参数。

## 持久化

SQLite 开启外键和写事务，表包括 `agents`、`delegations`、`tasks`、`audit_events`、`idempotency_records` 和记录幂等 schema 版本的 `web_gateway_schema`。`idempotency_records` 的主键为 `(actor, operation, idempotency_key)`，`actor` 为非空字段。默认数据库文件位于 `web/data/`，该目录已通过 `web/data/.gitignore` 排除，不应提交。

旧版 Web-1A 数据库使用 `(operation, idempotency_key)` 作为幂等主键。新版代码在单个 SQLite 写事务内把旧 `idempotency_records` 重命名为 `idempotency_records_legacy`，再创建 actor 绑定的新表；业务记录、审计记录和旧幂等响应均被保留。旧记录无法确定可信 actor，因此不会被归属到任意新 actor，也不会参与新表的重放。迁移后，同一旧 `Idempotency-Key` 会被视为该 actor 的新键并创建新记录；迁移过程可重复执行，不会清空或覆盖 legacy 表。

## 测试

```powershell
python -m unittest tests.test_web_gateway -v
python -m unittest discover -s tests -v
python -m compileall -q src run_web.py web
```
