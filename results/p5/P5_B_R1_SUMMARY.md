# P5-B-R1 — Harness + E1 / E2 First Measurement

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 基线与范围

| 项目 | 值 |
| --- | --- |
| Parent SHA | `c33599ef7798f56f187a75e00b066585feee9426` |
| Branch | `research/p5-b-r1-harness-e1-e2` |
| Protocol | `reports/P5_A_PERFORMANCE_PROTOCOL.md`（未修改） |
| Production code | 未修改（`src/online_budget/**`、电路、Schema 均未动） |
| E3 / E4 / E5 / E6 | 未启动 |

## 2. Harness

- `experiments/p5_benchmark/rust/src/bin/e1_crypto.rs`：`setup` / `prove` / `verify-core`（进程内计时）。
- `experiments/p5_benchmark/rust/src/bin/e2_batch.rs`：一次测试 Setup、N 份唯一 operation 的真实 proof。
- `harness/run_e1.py`、`harness/run_e2.py`：测量、原始样本、统计、环境与清单落盘。
- `harness/validate_results.py`：样本量、样本连续性、operation 唯一性、统计回算、SHA256 校验。
- `harness/statistics.py`：nearest-rank 分位数 + 10,000 次 bootstrap 95% CI。
- `harness/tests/**`：11 项单元测试。

## 3. 环境（实测，非历史值）

```
cpu: Intel(R) Core(TM) i7-14700 (20 physical / 28 logical)
ram_gb: 31.7
os: Windows-11-10.0.26320-SP0
rustc: 1.98.1 (48a229cea 2026-09-01)
python: 3.14.7
sqlite: 3.50.4
arkworks: ark-bls12-381/ff/groth16/serialize = 0.5.0
power_plan: 平衡
background_load: shared desktop; not isolated
cold_or_warm: warm（二进制与产物预先构建）
```

## 4. E1 密码学基线

Run：`results/p5/20261211T034544Z-c33599e`（warm-up 3，Setup n=10，其余 n=30；单位 µs）

| 指标 | n | mean | SD | min | p50 | p95 | p50 CI95 | p95 CI95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `T_setup` | 10 | 333,021.640 | 4,025.427 | 327,051.6 | 331,216.4 | 337,798.8 | [328,703.6, 337,565.0] | [334,997.8, 337,798.8] |
| `T_prove` | 30 | 415,266.003 | 10,823.029 | 396,976.3 | 414,111.1 | 432,296.7 | [409,402.6, 420,702.6] | [423,829.0, 439,019.2] |
| `T_verify_core` | 30 | 2,888.953 | 157.235 | 2,742.3 | 2,823.1 | 3,157.1 | [2,754.3, 2,945.9] | [3,059.8, 3,292.8] |
| `T_verify_cli` | 30 | 13,840.453 | 420.114 | 12,975.2 | 13,816.3 | 14,511.6 | [13,711.8, 13,930.4] | [14,148.4, 14,955.3] |

- Proof size：192 bytes（与 P2-A 历史值一致）。
- `T_verify_cli` 包含子进程启动与 JSON IPC，**不得解释为纯 Groth16 成本**（E6 模式 A）。
- `T_verify_core` 在 Rust 基准二进制内计时，不在 Runtime 进程内。
- 约束规模沿用 P2.5.2：21,329 constraints、9 PI。
- VK SHA256：`86d03571b0fa23a16c949bcfd2db194be5c490f06666bf4faadb7b5497b2b935`
- Proof SHA256：`6aecd2c08871ad0e07b8a5b6028972f75a415f5f3d38877b958fcbb74d6ad6a3`
- Proving key 为一次性测试产物，测量后删除（SHA256 记入 manifest）。

## 5. E2 单次 Runtime 成功调用

Run：`results/p5/20261211T034629Z-c33599e`（warm-up 5，成功样本 n=100；单位 µs）

| 指标 | n | mean | SD | min | p50 | p95 | p50 CI95 | p95 CI95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `T_e2e_inc` | 100 | 35,225.175 | 8,710.303 | 31,051.5 | 33,414.3 | 41,931.6 | [33,161.4, 33,798.7] | [37,716.7, 42,835.5] |
| `T_admission_inc` | 100 | 23,204.523 | 927.416 | 20,940.3 | 23,193.0 | 24,861.4 | [22,920.7, 23,413.4] | [24,361.9, 24,972.0] |
| `T_verify_cli` | 100 | 14,161.909 | 876.117 | 12,204.5 | 14,100.7 | 15,691.6 | [13,915.4, 14,284.0] | [15,356.7, 16,060.6] |
| `T_reserve` | 100 | 7,195.636 | 7,199.761 | 4,396.5 | 5,492.8 | 13,415.9 | [5,410.4, 5,599.9] | [8,399.6, 15,042.5] |
| `T_handler` | 100 | 1.527 | 0.593 | 1.1 | 1.4 | 1.9 | [1.4, 1.4] | [1.8, 2.4] |
| `T_complete` | 100 | 4,804.785 | 2,862.822 | 4,079.0 | 4,378.6 | 4,907.5 | [4,331.8, 4,425.1] | [4,712.0, 8,936.0] |
| `T_commit_standalone` | 100 | 8,280.340 | 331.711 | 7,897.5 | 8,242.6 | 8,626.1 | [8,210.1, 8,275.4] | [8,501.1, 8,754.9] |
| `T_admission_excl_derived` | 100 | 762.274 | 353.325 | -1,478.0 | 780.2 | 1,234.3 | [750.4, 826.9] | [1,066.3, 1,276.0] |
| `T_glue_derived` | 100 | 18.704 | 4.279 | 15.3 | 17.4 | 26.9 | [17.2, 17.7] | [21.7, 31.2] |

运行校验（`summary.json.checks`）：

- accepted calls：100，handler 调用：105（含 5 次 warm-up）
- 唯一 operation_id：100；唯一 args：105
- 预算：quota = 1000，final consumed = 945（105 次调用 × cost 9）
- 每次调用均完整执行 Admission → Reserve → Handler → Complete；无重放、无拒绝混入成功样本

分解说明：

- `T_e2e_inc` 含所有探针开销，探针均为调用点包装，生产代码未改。
- `T_commit_standalone` 是在调用路径外复现同样四次承诺重算，**不是路径内探针**。
- `T_admission_excl_derived = admission_inc − verify_cli − commit_standalone`，出现小幅负值属正常，已在 manifest 与本节披露。
- `T_glue_derived` 为残差，p50 约 17 µs。
- E2 的 VK SHA256：`5c92a89fddcce82aea0e8a2f7c9d79096b1ab6d2230cf839857f423f7f5c6170`；batch manifest SHA256：`40df5b2feaa8a0213b2fb951595315ee8c2bb7d5a25098278194410add93853c`。

## 6. 协议偏离与未测量项

1. `T_verify_cli` 为 CLI 整体开销（E6 模式 A），未拆 `T_process_start` / `T_protocol_io`；本轮不伪造拆分数据。
2. `T_admission_inc` 使用调用点包装 `p252_dispatch.admit_authorization`，生产代码零修改。
3. `T_commit` 以路径外复现方式测量，标记为 `T_commit_standalone`。
4. `T_admission_excl_derived` 为派生值，可能为噪声或负值。
5. 未测量：E3 多次调用、E4 并发、E5 存储三臂、E6 汇总。
6. 测试 Setup 为一次性 CSPRNG Setup，非生产可信设置。
7. 机器为共享桌面，未做 CPU 隔离；异常样本不剔除。

## 7. 验收命令与结果

```
python -m pytest experiments/p5_benchmark/tests -q
→ 11 passed

python experiments/p5_benchmark/harness/run_e1.py --samples 30 --setups 10 --warmup 3
→ exit 0；results/p5/20261211T034544Z-c33599e

python experiments/p5_benchmark/harness/run_e2.py --samples 100 --warmup 5
→ exit 0；results/p5/20261211T034629Z-c33599e

python experiments/p5_benchmark/harness/validate_results.py --run-dir results/p5/20261211T034544Z-c33599e
→ OK
python experiments/p5_benchmark/harness/validate_results.py --run-dir results/p5/20261211T034629Z-c33599e
→ OK
```

## 8. 证据等级

- **VERIFIED**：harness 源码、Rust 二进制源码、结果文件结构与 SHA256 清单、提交差异。
- **REPORTED**：本轮本地 pytest、`cargo build`、E1/E2 实际运行与上表数值（尚未由审查方在同一 Worktree 复跑）。
- **NOT IMPLEMENTED**：E3/E4/E5/E6、CLI 内部分解、生产代码内探针。
