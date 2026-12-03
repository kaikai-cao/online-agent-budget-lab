# P2.5.1-C.2-B1-R1 — Canonical u64 Wire Encoding Alignment

## 1. 任务边界

- BASE：`e73811928cec17a584fa7e890778e0030c2efd36`
- Branch：`p2-5-1-c-2-b1-r1-canonical-u64-wire`
- 目标：只修复 Web-1B1 Rust Adapter 的 u64 JSON wire 编码，使其遵守 `web/spec/DATA_MODEL.md` 的规范十进制字符串要求。
- 本阶段不修改 `web/spec/DATA_MODEL.md`、`web/spec/openapi.yaml`、Web-1A、C.0、旧 D9 API、三证明 verifier、C.1 Trust Adapter、任何电路或 public input 顺序。
- 本阶段不实现 HTTP API、Python-Rust IPC、生产 VK / Publisher Registry / RootRecord 配置，也不进入 Web-1B2。

## 2. 实际修改文件

1. `experiments/p2_5_1_web_proof_adapter/src/wire.rs`
2. `experiments/p2_5_1_web_proof_adapter/src/errors.rs`
3. `experiments/p2_5_1_web_proof_adapter/tests/common/mod.rs`
4. `experiments/p2_5_1_web_proof_adapter/tests/typed_public_inputs.rs`
5. `research/p2_5_1_multi_agent_minimal_relation/P2_5_1_C_2_B1_R1_U64_WIRE_ALIGNMENT.md`（新增）

未修改：`tests/adapter_boundary.rs`、`tests/proof_wire_roundtrip.rs`、`Cargo.toml`、`Cargo.lock`、`src/lib.rs`、`src/encoding.rs`。基线中不存在 `experiments/p2_5_1_web_proof_adapter/README.md`，因此未创建。

## 3. Wire 类型变更

- `O2PublicInputsWire::policy_version`：`u64` → `String`
- `RAuthPublicInputsWire::o2_policy_version`：`u64` → `String`

所有请求结构仍保留 `#[serde(deny_unknown_fields)]`。底层 `O2PublicInputs`、`RAuthPublicInputs`、三证明 verifier 和 public input 顺序均未改变。

现在：

- `{"policy_version":"1"}` 与 `{"o2_policy_version":"1"}` 可以反序列化；
- `{"policy_version":1}` 与 `{"o2_policy_version":1}` 失败；
- 浮点、布尔、null 等 JSON 类型也失败；
- serde 不再自动接受 JSON number。

## 4. Canonical u64 parser

新增可复用函数：

```rust
pub fn parse_canonical_u64_decimal(value: &str) -> Result<u64, WireError> {
    if value.is_empty() {
        return Err(WireError::InvalidCanonicalU64);
    }
    if value.len() > 20 {
        return Err(WireError::CanonicalU64TooLong);
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(WireError::InvalidCanonicalU64);
    }
    if value.len() > 1 && value.as_bytes()[0] == b'0' {
        return Err(WireError::NonCanonicalU64);
    }
    value.parse::<u64>().map_err(|_| WireError::U64Overflow)
}
```

检查顺序与语义：

1. 空字符串 → `InvalidCanonicalU64`
2. 长度超过 20 → `CanonicalU64TooLong`
3. 非 ASCII 数字（负号、正号、小数点、空格、科学计数法等）→ `InvalidCanonicalU64`
4. 非零值前导零或 `"00"` → `NonCanonicalU64`
5. 数值超过 `u64::MAX` → `U64Overflow`
6. 仅 `"0"` 或 `[1-9][0-9]*` 且溢出检查通过 → 接受

不使用浮点数中转，不截断、不饱和转换、不取模、不静默规范化输入。

新增 `WireError` 变体：

- `InvalidCanonicalU64`
- `NonCanonicalU64`
- `CanonicalU64TooLong`
- `U64Overflow`

`Display` 与 `wire_failure_code` 均已覆盖；原 `InvalidPolicyVersion` 被替换，未保留含糊分类。

## 5. 转换边界

`parse_o2_public_inputs()` 与 `parse_r_auth_public_inputs()` 先调用 `parse_canonical_u64_decimal()`，成功后通过 `Fr::from(u64)` 进入既有 typed public input 结构。底层字段类型与顺序不变：

- O2 `policy_version` 对应 `Fr::from(parsed_u64)`
- R_auth `o2_policy_version` 对应 `Fr::from(parsed_u64)`

## 6. 测试覆盖

### 6.1 合法边界

`"0"` → 0、`"1"` → 1、`"42"` → 42、`"18446744073709551615"` → `u64::MAX`，全部接受。

### 6.2 非法输入

`""`、`"-1"`、`"+1"`、`"1.0"`、`"1e3"`、`" 1"`、`"1 "` → `InvalidCanonicalU64`；
`"00"`、`"01"`、`"00000000000000000000"` → `NonCanonicalU64`；
`"18446744073709551616"` → `U64Overflow`；
`"184467440737095516160"` → `CanonicalU64TooLong`。

### 6.3 JSON 类型与密码学转换

- 两个 u64 字段均验证 string 接受、integer/float/bool/null 拒绝；
- `policy_version: "1"` 解析为 `Fr::from(1u64)`；
- `o2_policy_version: "42"` 解析为 `Fr::from(42u64)`；
- 除目标字段外，其他 public input 字段与冻结 `as_vec()` 顺序不变；
- 原有真实 Proof、Root Trust、anchor mismatch 和 proof failure 分类测试继续通过。

## 7. 门禁结果

实际执行命令（均在新 worktree 内、无测试过滤）：

```text
cargo fmt --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml -- --check
cargo clippy --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path experiments/p2_5_1_web_proof_adapter/Cargo.toml
cargo test --manifest-path experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
cargo test --manifest-path experiments/p2_5_1_c1_resource_edge_root_trust/Cargo.toml
git diff --check
git diff --cached --check
```

结果：

- Web-1B1-R1 adapter crate：27 passed / 0 failed / 0 ignored / 0 filtered out（含 0 unit、10 adapter_boundary、6 proof_wire_roundtrip、11 typed_public_inputs、0 doc-test）
- 原三证明 verifier crate：34 passed / 0 failed / 0 ignored / 0 filtered out（10 + 24 + 0 doc-test）
- C.1 Trust Adapter crate：53 passed / 0 failed / 0 ignored / 0 filtered out（11 + 16 + 18 + 4 + 1 + 3 + 0 doc-test）
- fmt/clippy 通过；clippy 使用 `-D warnings`，没有编译警告
- `git diff --check` 与 `git diff --cached --check` 通过
- 白名单、冻结文件、敏感信息与构建产物核验通过

首次 `cargo test` 在工具默认时限内被终止，未产生测试结果，不是测试失败；随后按更长时限重跑并通过。

## 8. 未解决问题与剩余风险

1. `DATA_MODEL.md` 与 `openapi.yaml` 对 u64 的契约差异仍未统一；本阶段只遵循 DATA_MODEL，未改 OpenAPI。
2. Fr hex 的大小端/前缀口径问题未处理，保持 Web-1B1 现状。
3. `failure_code` 字符串仍为适配层约定，C.0 未冻结该枚举。
4. 未实现 HTTP `/proofs/verify`，也未引入生产 VK、Publisher Registry 或 RootRecord 配置。
5. 测试使用固定 Rust 测试夹具，不声称生产配置或 CI 通过。

最终状态：`P2_5_1_C_2_B1_R1 = READY_FOR_INDEPENDENT_REVIEW`。停止，等待独立审查。
