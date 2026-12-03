# P2.5.1-C.2-B1.5 — Web API Contract Alignment

## 1. 基线与边界

- Repository：`kaikai-cao/online-agent-budget-lab`
- BASE：`db4dc7b3e5bdf0925fd53303bef9502ba287af2b`
- Parent：`e73811928cec17a584fa7e890778e0030c2efd36`
- Branch：`p2-5-1-c-2-b1-5-api-contract-alignment`
- Worktree：`D:\Research\online-agent-budget-lab-p2-5-1-c-2-b1-5-api-contract-alignment`

本阶段只在契约层补齐 Rust Proof Runtime Adapter 与现有 Web API 契约之间已经确认的断层。未修改 Rust 实现、Web-1A 数据库与业务逻辑、HTTP 服务、三证明验证器、C.1 Trust Adapter、冻结电路或 public input 顺序。未进入 Web-1B2。

## 2. 修改文件

- `web/spec/DATA_MODEL.md`
- `web/spec/openapi.yaml`
- `tests/test_web_contract_alignment.py`（新增）
- 本阶段报告文件（新增）

白名单以外文件没有修改。基线中不存在 Rust Adapter README，因此未创建。

## 3. u64 对齐范围

仅修改两个已经由 R1 实测确认不一致的字段：

- `O2PublicInputs.policy_version`
- `RAuthPublicInputs.o2_policy_version`

它们在 OpenAPI 中改为 `$ref: '#/components/schemas/CanonicalU64Decimal'`：

- `type: string`
- `pattern: '^(0|[1-9][0-9]*)$'`
- `maxLength: 20`
- 范围 `0..=18446744073709551615`
- 服务端先解析为 `u64`，再进入 Fr/u64 规范化

其余 `Delegation`、`Task`、`AuthorizationRequest`、`AllocationRecord`、`JournalEntry` 等历史 `integer` / `int64` 字段保持原状。静态测试对这 22 个字段做完整快照断言，确认没有被意外修改。它们属于历史 API 字段语义，尚未完成统一；不能因为本次测试通过就宣称全 API 的 u64 编码已经一致。不能仅凭 `integer` / `int64` 类型就把时间戳、深度等非 u64 计数语义一并替换。

`ResourceEdgeRoot` 的三个 u64 字段 `mapping_version` / `map_epoch` / `ledger_state_version` 继续保持原有 canonical decimal string 定义。

## 4. Fr 编码对齐

新增 `FrHex64` 契约组件，口径直接对照 `experiments/p2_5_1_web_proof_adapter/src/encoding.rs`：

- 恰好 64 个小写十六进制字符；
- 对应 32 字节；
- 编码字节序为 little-endian；
- 不带 `0x` 前缀；
- 必须是规范化域元素，值必须小于域模数；
- little-endian 指编码字节序，十六进制文本本身不得反转或重排。

`O2PublicInputs`、`RAuthPublicInputs`、`B318PublicInputs` 中所有由 Rust Adapter 通过 `decode_canonical_fr_hex()` 解析的字段均引用 `FrHex64`；两个 u64 字段仍引用 `CanonicalU64Decimal`。本阶段不修改 `encoding.rs`，不重新定义密码学编码。

## 5. Proof / Root Trust / VK Set 边界

契约仅冻结当前 Rust Adapter 已经实现的边界：

- 三份 proof 是 Base64 包装的 Arkworks `CanonicalSerialize` compressed Groth16 `Proof<Bls12_381>`；
- `vk_set_id` 是服务端 pinned VK 集合引用，调用方不能提交 VK material；
- `resource_edge_root_id` 是 RootRecord 引用，不是 commitment 值；
- `trusted_resource_edge_root_commitment` 不得由请求方注入，也不从 proof public input 反推；
- 引用字段存在不等于可信配置已经部署。

本阶段不声称生产级 VK Set、Publisher Registry 或 RootRecord 配置已完成，不实现 HTTP `/proofs/verify`。

## 6. failure_code 语义

记录当前 Rust Adapter 的三类错误前缀：

- `Wire(...)`
- `RootTrust(...)`
- `ProofVerification(...)`

静态测试读取 `src/errors.rs`，确认上述前缀来自当前实现；同时读取 OpenAPI 描述，确认这些前缀只被描述为当前适配层分类表现，不是已经冻结的 C.0 公共 API 错误码枚举。Web-1B2 仍需明确 HTTP 状态码、错误响应结构和内部错误到外部错误的映射。

## 7. 静态契约测试

新增 `tests/test_web_contract_alignment.py`，覆盖：

1. 两个 u64 字段是 string 且不再是 integer；
2. `CanonicalU64Decimal` 的 pattern、长度与范围；
3. 三组 typed public inputs 的 Fr 字段全部引用 `FrHex64`；
4. `FrHex64` 描述与 `encoding.rs` 的实际 little-endian/no-prefix/canonical 实现一致；
5. proof Base64 compressed 描述与 `encoding.rs` 的 compressed/trailing-bytes 检查一致；
6. `ProofVerifyRequest` 不含 trusted root commitment、VK material、publisher registry、root record、actor、time 等禁止字段；
7. `failure_code` 只反映当前适配层前缀，不冻结公共枚举；
8. 22 个历史 integer/int64 字段集合与类型/格式快照不变；
9. `ResourceEdgeRoot` 三个 canonical u64 字段保持原状；
10. 范围限制在契约文档中明确写出。

## 8. 已执行验收

- 静态契约测试：9/9 通过，0 失败，0 忽略，0 过滤。
- Web 网关回归：22/22 通过。
- 全量 Python 测试：343 运行，OK，64 skipped，0 失败，0 错误。
- Rust Adapter 回归：27 通过，0 失败，0 忽略；lib/doc-test 为 0。
- `python -c "import yaml; yaml.safe_load(...)"`：OpenAPI YAML 解析通过。
- `git diff --check`：通过。
- 敏感信息扫描：未发现私钥、token、密码或同类敏感信息。
- 白名单与构建产物：仅 4 个白名单文件变化；测试产生的 `target/` 已清理，未进入暂存。

## 9. 未解决风险

1. 全 API u64 语义仍未统一；本阶段只修两个已确认不一致的 proof PI 字段。
2. Fr hex 历史口径只在 proof typed public inputs 上被明确化；其他 API 字段的 hex 端序/前缀仍需单独核对。
3. `failure_code` 仍是适配层字符串映射，不是公共错误码枚举。
4. HTTP 状态码、错误响应结构、内部错误到外部错误的映射留待 Web-1B2。
5. 服务端生产 VK Set、Publisher Registry、RootRecord 与 trusted root 配置尚未部署；本阶段不作相关承诺。
6. 无 GitHub Actions workflow run 才是可陈述事实；本阶段不声称 CI 通过。

最终状态：

```text
P2_5_1_C_2_B1_5 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不自动进入 Web-1B2。
