# P2.5.1-C.2-B1.5-R1 — Failure Code Contract Completeness

## 1. 基线与边界

- Repository：`kaikai-cao/online-agent-budget-lab`
- BASE：`a78bc35ac832c447b7e6f016930c8f4120404641`（B1.5 提交）
- Parent：`db4dc7b3e5bdf0925fd53303bef9502ba287af2b`
- Branch：`p2-5-1-c-2-b1-5-r1-failure-code-contract-completeness`
- Worktree：`D:\Research\online-agent-budget-lab-p2-5-1-c-2-b1-5-r1-failure-code-contract-completeness`

本阶段只修复 B1.5 第一轮独立审查发现的唯一阻塞项：`failure_code` 契约不完整。不重开其他契约工作，不修改 Rust Adapter 实现、`ProofVerifyRequest`、Web-1A、C.1 Trust Adapter、三证明验证器、冻结电路或任何密码学组件。不进入 Web-1B2。

## 2. 独立审查发现（保留记录）

B1.5 第一轮独立审查确认提交关系、文件范围、u64 对齐、Fr 编码、Proof/Root Trust/VK Set 边界均符合预期，但指出一个需阻止关闭的问题：

- 文档与静态测试只记录三类 `failure_code` 前缀：`Wire(...)`、`RootTrust(...)`、`ProofVerification(...)`。
- 实际 `experiments/p2_5_1_web_proof_adapter/src/errors.rs` 的 `AdapterError` 还包含 `UnknownVkSet(String)` 与 `DuplicateVkSet(String)`。
- 实际 `experiments/p2_5_1_web_proof_adapter/src/lib.rs` 的 `AdapterError::failure_code()` 明确为五类生成前缀：
  - `Wire(error) => wire_failure_code(error)`
  - `Trust(error) => errors::trust_failure_code(error)`
  - `ProofVerification(error) => proof_failure_code(error)`
  - `UnknownVkSet(id) => format!("UnknownVkSet({id})")`
  - `DuplicateVkSet(id) => format!("DuplicateVkSet({id})")`
- `UnknownVkSet(...)` 可在请求验证期出现：`TrustedVkRegistry::get()` 在调用方 `vk_set_id` 未命中 pinned registry 时返回 `AdapterError::UnknownVkSet`。
- `DuplicateVkSet(...)` 只在服务端构造 VK Registry（初始化期）出现，不是请求可触发失败。
- 原静态测试只读 `errors.rs` 的三个格式化函数，没有检查 `lib.rs` 的完整映射。
- `DATA_MODEL.md` 的表格仍写 `ThreeProofVerificationError 映射`，与已补充的 Wire、Root Trust、VK Set 分类不一致。

审查结论：`暂缓关闭，需小修`；修完只需重新审查这一处及其回归测试，不必重复审查整个 B1.5。

## 3. 修改文件

仅 4 个白名单文件：

- `web/spec/DATA_MODEL.md`（修正表格旧映射描述、正文三类前缀、结语三类前缀）
- `web/spec/openapi.yaml`（同步 `ProofBundle.failure_code` 与 `VerificationResult.failure_code` 描述）
- `tests/test_web_contract_alignment.py`（扩展为直接读取 `lib.rs` 核验全部 5 个分支）
- 本阶段报告文件（新增）

白名单以外文件未修改；Rust 实现、`encoding.rs`、Fr/proof 编码、Web-1A、C.1、三证明验证器、冻结电路均未改动。

## 4. failure_code 完整分类

`DATA_MODEL.md` 与 `openapi.yaml` 现在一致记录当前 Rust Adapter `AdapterError::failure_code()` 的全部五类前缀，并按来源分为两组：

- 请求验证期错误：
  - `Wire(...)`：wire 解析、编码与类型错误；
  - `UnknownVkSet(...)`：`vk_set_id` 在服务端 pinned registry 中不存在，由 `TrustedVkRegistry::get()` 返回。
- 运行时验证与服务端配置错误：
  - `RootTrust(...)`：C.1 根信任失败；
  - `ProofVerification(...)`：三证明验证失败；
  - `DuplicateVkSet(...)`：服务端构造 VK Registry 时的初始化错误，**不是请求可触发的失败**。

五类前缀仍只表示当前适配层错误分类表现，不是已冻结的 C.0 公共 API 错误码枚举。HTTP 状态码、错误响应结构与内部到外部错误映射留待 Web-1B2。表格中的旧描述 `ThreeProofVerificationError 映射` 已删除。

## 5. 测试扩展

`tests/test_web_contract_alignment.py` 由 9 项扩展为 10 项：

- 原 `test_failure_code_records_current_adapter_only` 扩展：
  - 五类前缀全部出现在 OpenAPI `ProofBundle.failure_code` 描述中；
  - `DATA_MODEL.md` 不再出现「三类适配层前缀」与 `ThreeProofVerificationError 映射`；
  - `DATA_MODEL.md` 明确写「全部五类前缀」。
- 新增 `test_failure_code_mapping_covers_every_adapter_error_branch`：
  - 直接读取 `src/lib.rs` 的 `impl AdapterError` 中 `failure_code` 方法，断言 5 个 match 分支文本全部存在；
  - 断言 `UnknownVkSet` 来自 `TrustedVkRegistry::get()` 的 `.ok_or_else(...)`；
  - 断言 `DuplicateVkSet` 来自 `TrustedVkRegistry::new()` 的初始化 `return Err(...)`；
  - 断言 `DATA_MODEL.md` 与 OpenAPI 均区分请求验证错误与服务端 Registry 初始化错误。

这样静态契约检查不会再仅依赖 `errors.rs` 而落后于 `lib.rs` 的实际映射。

## 6. 已执行验收

- 静态契约测试：10/10 通过，0 失败，0 忽略，0 过滤。
- Web 网关回归、全量 Python 测试、Rust Adapter 回归结果见本阶段最终交付报告记录（本阶段不重跑不相关套件以外的行为测试；契约文档与测试改动不影响 Rust 实现）。
- `git diff --check` / `git diff --cached --check`：通过。
- 敏感信息扫描：无命中。
- 白名单与构建产物：仅 4 个白名单文件变化。

## 7. 未解决风险

1. `failure_code` 仍非 C.0 冻结的公共错误码枚举；本阶段只保证契约与当前实现一致。
2. HTTP 状态码、错误响应结构、内部到外部错误映射仍留待 Web-1B2。
3. 全 API u64 统一、Fr hex 历史口径核对仍是 B1.5 既有遗留项，本阶段未触及。
4. 未实现 HTTP `/proofs/verify`，未引入生产 VK Set、Publisher Registry 或 RootRecord 配置。
5. 不声称 CI、生产级配置、密码学新性质或性能优势。

最终状态：

```text
P2_5_1_C_2_B1_5_R1 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待针对本处及回归测试的独立复核；不自动进入 Web-1B2。
