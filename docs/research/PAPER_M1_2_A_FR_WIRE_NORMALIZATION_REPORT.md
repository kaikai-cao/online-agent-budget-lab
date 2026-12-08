# PAPER-M1.2-A — Runtime Gate Fr Wire Normalization

任务：修复 Runtime Proof Gate 的 CLI LE / Runtime BE 编码边界
Parent：`ad753ff953a126d6e354a8d7645663486133ae8a`
分支：`i1-3-paper-m1-2-a-fr-wire-normalization`
Worktree：`D:/Research/online-agent-budget-lab-paper-m1-2-a-fr-wire-normalization`
状态：**PAPER_M1_2_A = READY_FOR_INDEPENDENT_REVIEW**

> 本阶段只修复 Gate 边界编码，不修改 CLI 协议、电路、PI 布局、TrustAdapter、
> Root Trust 或 Proof Service；未启动 M1.2-B 的三条 HTTP 路径。

## 1. Phase 0（VERIFIED）

| 检查 | 结果 |
|---|---|
| Parent `ad753ff9…3ae8a` | 存在且一致 |
| 目标分支（本地 / 远端） | 均不存在 |
| 目标 worktree 路径 | 创建前不存在；已从 Parent 新建，HEAD `ad753ff9`，clean |
| Publish Root `84fbb342…a3995a2` | clean，未变化 |
| 原 F1 / F1-R1 worktree | clean，未修改 |
| 清理 / 重置 / 覆盖性 Git 操作 | 未执行 |

## 2. 白名单授权记录

任务包原白名单仅含 `tests/test_web_runtime_execution.py`。核对源码后发现另外 4 个既有
Runtime 测试模块用 Runtime big-endian（`.hex()`）直接构造合成 bundle，任何正确的 LE wire
修复都会使它们失败，且它们各自定义 payload 构造器、无可复用的共享 helper。

已向任务发起人报告该阻塞并获得明确授权：**扩展测试白名单**至
`tests/test_runtime_proof_gate.py`、`tests/test_agent_runtime.py`、
`tests/test_d10_tool_execution.py`、`tests/test_b1_2_agent_allocation_admission.py`。
这些文件只做“合成 payload 改为 CLI LE 测试向量”的适配，不涉及生产逻辑。

## 3. 源码核对（VERIFIED）

1. Rust CLI wire 为 canonical little-endian：`experiments/p2_5_1_web_proof_adapter/src/encoding.rs`
   使用 `Fr::from_le_bytes_mod_order` / `to_bytes_le`。
2. Gate 旧实现 `_decode_canonical_fr_hex` 以 big-endian 解释 `bytes.fromhex(value)`。
3. Gate 在 verifier 调用前直接与 `terminal_*_commit`（32 字节 BE）做 `!=` 比较。
4. 因此真实 bundle 在字段比较阶段即被拒绝，尚未触达 CLI。

## 4. 实现（仅 Gate 边界）

`src/online_budget/agent_runtime.py`：

- 新增 `_decode_cli_wire_fr_hex(value, field) -> bytes`，替换原 `_decode_canonical_fr_hex` 的
  Gate 调用；语义分层明确（CLI wire 解码，非通用 canonical Fr 解码）。
- 处理顺序严格对应任务包：
  1. 必须是 64 位小写十六进制字符串（长度、字符集校验）；
  2. `bytes.fromhex` 得到 canonical LE 字节；
  3. 反转为 Runtime BE 字节；
  4. 以 `int.from_bytes(runtime_be, "big") < FR_MODULUS` 做 canonical 范围校验；
  5. 与 Runtime 重算 commitment 比较；
  6. 比较通过后仍把**原始 payload**（`dict(payload)`）传给 verifier，未回写任何字段。

未修改：CLI 协议、输出/输入编码、电路、PI 布局、Root Trust、Proof Service。

## 5. 测试（VERIFIED）

### A. 编码单元测试 — `tests/test_web_runtime_execution.py`

```text
test_all_four_terminal_fields_round_trip ... ok
test_invalid_wire_forms_are_rejected ... ok      # 62/66 位、非十六进制、大写
test_out_of_range_wire_value_is_rejected ... ok  # Fr 模数本身
```

覆盖 arguments / agent / resource / cost 四个字段；合法 LE 输入反转后与已知 Runtime
commitment 逐字节相等；非法长度、大写、非十六进制、越界均被拒绝。

### B. Gate 行为测试 — `tests/test_web_runtime_execution.py`

```text
test_valid_wire_bundle_reaches_verifier_unchanged ... ok
test_each_wrong_terminal_field_is_rejected_before_verifier ... ok  # 4 字段逐一
test_root_mismatch_is_rejected_before_verifier ... ok
test_vk_set_mismatch_is_rejected_before_verifier ... ok
```

记录型 verifier 断言：进入 verifier 的 payload 与传入 payload 完全相等，四项 wire 字符串
保持原 LE 形式；任一字段错误、Root mismatch、VK Set mismatch 均在 verifier 前拒绝
（`calls == 0`）。

### C. 真实证明验收 — `tests/test_web_real_proof_cli_e2e.py`

复用 F1/F1-R1 的真实 O2 / R_auth / B3.18 三证明 fixture（wire 保持 canonical LE）：

```text
test_gate_accepts_real_wire_bundle_and_cli_returns_valid ... ok
test_official_rust_cli_returns_valid ... ok
test_runtime_terminal_bindings_match_byte_for_byte ... ok
test_wire_fields_encode_the_same_field_values ... ok

Ran 8 tests in 127.061s

OK
```

关键断言：`RuntimeProofGate.enforce()` 接受真实 bundle；传入真实 CLI 的 payload 与原始
bundle 完全相等（四项仍为 LE）；官方 Rust CLI 返回 `VALID`。未使用 mock verifier 或
stub subprocess。

### D. 回归（VERIFIED）

```text
python -m unittest tests.test_runtime_proof_gate tests.test_agent_runtime \
  tests.test_d10_tool_execution tests.test_b1_2_agent_allocation_admission \
  tests.test_web_runtime_execution
Ran 121 tests in 13.825s

OK

./run-tests.ps1
Ran 1631 tests in 95.104s

OK (skipped=72)
```

`git diff --check` 通过（提交前复核）。

## 6. 结论与边界

- 同一份真实 bundle 现在同时被 Gate 与官方 CLI 接受，且 CLI 侧输入字节未变化。
- 该修复只影响 Gate 的比较输入，不改变任何证明、public input 或执行授权语义。
- M1.2-B（真实 HTTP 三条路径）仍为 `NOT_VERIFIED`，本阶段未启动。

```text
PAPER_M1_2_A = READY_FOR_INDEPENDENT_REVIEW
```
