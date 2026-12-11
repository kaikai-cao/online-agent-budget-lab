# P5-B-R1-R2 — Measurement Corrections

**Status: P5-B-R1-R2 = READY_FOR_INDEPENDENT_REVIEW**

## 1. 基线与范围

| 项目 | 值 |
| --- | --- |
| Parent SHA | `189b4659fdad1e605f226f613dcaeb3694a1a2d4` |
| Branch | `research/p5-b-r1-r2-measurement-corrections` |
| R1 run 目录 | 未修改（`20261211T034544Z-c33599e`、`20261211T034629Z-c33599e`） |
| 生产代码 / 电路 / Schema / P5-A 协议 | 未修改 |
| E3 / E4 / E5 | 未启动 |

## 2. 修正 A — E1 Setup 的 warm-up 口径

**原问题**：R1 的 `run_e1.py` 对 Setup 传入 `warmup=0`，Rust `run_setup()` 也没有 warm-up 逻辑，因此 R1 的 Setup 样本是未 warm-up 的独立测量，不能标记为 `w_crypto=3` 稳态样本。

**修正**：

- `e1_crypto setup` 现在使用 `<samples> <warmup>`：先执行 3 次不计时的 Setup，再测量 10 次。
- 仅保留计时的 10 个样本；warm-up 样本不写入 CSV。
- 补测作为**独立 run**：`results/p5/20261211T041444Z-189b465`，manifest `experiment = E1_SETUP_RETEST`，`setup_warmup = 3`。

补测原始样本（µs，n=10）：

| sample | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T_setup | 330,141.1 | 326,257.0 | 327,286.0 | 330,843.2 | 330,543.0 | 327,964.8 | 337,490.8 | 352,511.8 | 344,569.4 | 345,832.0 |

统计：n=10，mean 335,343.910，SD 9,230.281，min 326,257.0，p50 330,543.0（CI95 327,286.0–344,569.4），p95 352,511.8（CI95 337,490.8–352,511.8），max 352,511.8。

- VK SHA256：`fbf238de9d7bc2cda2f4b227b8144586b52b0dc16fa9400acd586fb010af58a1`
- `raw_e1.csv` SHA256：`5c5d62d37a754c23bbd6923e087022e9e99c9a5e91aefa2fbf9fd4b8a75f555e`
- `summary.json` SHA256：`4213c353fbf45ad3066b343f9e3a32d3091618d8024862532f3a14c6893d4c8d`
- 补测 run 通过 `validate_results.py` → OK（含样本量、连续性、统计回算、SHA256 校验）

R1 的 Setup 数据状态：**非稳态（warm-up=0）**，保留为历史原始数据，不并入补测统计，也不与新样本混组比较。

## 3. 修正 B — E2 分解口径

R1 原始 `raw_e2.csv` 未被修改。指标重新分类如下：

| 指标 | 状态 | 说明 |
| --- | --- | --- |
| `T_e2e_inc` | 有效 | `runtime.invoke()` 外部计时，含探针开销 |
| `T_admission_inc` | 有效 | 调用点包装 `admit_authorization`，路径内 |
| `T_verify_cli` | 有效 | 真实 Rust 验证 CLI 往返（含进程启动与 JSON IPC） |
| `T_reserve` / `T_complete` | 有效 | 真实 Store 子类计时，路径内 |
| `T_handler` | 有效 | Handler 包装计时 |
| `T_commit_standalone` | **仅供参考** | 路径外独立复现四次承诺重算，不是本次 Admission 内部样本 |
| `T_admission_excl` | **NOT_MEASURED** | 无路径内 `T_commit` 探针，撤回 `T_admission_excl_derived` 的 exclusive 解释 |
| `T_glue_derived` | 顶层残差 | 仅表示 E2E 与四个顶层阶段之差，不代表内部叶子节点分解完成 |

`T_admission_excl_derived = admission_inc − verify_cli − commit_standalone` 曾出现最小值 −1,478 µs，证明该扣减不具备逐样本 exclusive 语义；该列保留在 R1 CSV 中作为历史记录，但不再作为 Admission exclusive latency 使用。

## 4. 修正 C — 参数失败经过与来源绑定

### 4.1 首次 quota 参数失败

R1 首次运行使用 `quota = 10,000,000`、`cost = 1`。电路约束要求 `delegation.quota <= parent_quota (1000)`，导致 `T_prove` 产出的证明在验证时为 false；运行在 `verify-core` 阶段以 exit 1 终止。该失败 run 目录已删除，未纳入交付。

修正后采用 `quota = 1000`、`cost = 9`：105 次调用（5 warm-up + 100 测量）共消费 945，仍在 1000 以内。该参数记录在 E2 batch manifest（`quota=1000, cost=9`）。

此失败未写入 R1 的 `run_manifest.json`（R1 目录按本次任务要求保持原样），在此明确补记。

### 4.2 Harness 源码绑定

R1 两个 manifest 的 `git_sha` 为 `c33599ef`（测量时的仓库 HEAD），不等于包含 Harness 的 `189b4659`。因此 R2 新增 `harness_source_sha256`，直接绑定执行时的源文件：

```
harness/collect_environment.py  e93c1fbd752866fce61ff57744e2631696b9bcc426b147e6a4120be3e6fab8b9
harness/common.py               ec97c7c0ee0b8584b7c3ef84937204cc294ec1e6447e551ff8d70c77794dd3d0
harness/run_e1.py               b61701bb6bcb9957578c9f7b95ef99586231efbd9bfc892de0147cf0fc48a953
harness/run_e2.py               e723513f0347ee606b9bd4845895e2fc1c97c7738532fa0ab42525a563d0cd96
harness/statistics.py           e0c38f99d054f1a21606f8e08d7c2917e895c9ca481249ac7e7701972fca0563
harness/validate_results.py     daf43b968c443009eb02646408dfe9ce99dee1db30278c0b997c62e61a9e4c6e
rust/src/bin/e1_crypto.rs       24bcecb7d0bb4446857164e6b0cc8fa4f0f4b5f16f2c41728a2b6e101106ce72
rust/src/bin/e2_batch.rs        556b900db0faa5198dd5af79bcec9e213ff7916c8d3e0bec2f5db63abbf7c6e7
rust/src/common.rs              73700ca514c51d594f478183f6eb9394ff6d2637c7f4a3b823c33e92188fe27f
rust/Cargo.toml                 9a5b2c1d96f224dc897cba6185bab63ab133023cd4aaa5b880de17ae93113a23
rust/Cargo.lock                 97d7ece91beed4fe8026db938419a9cbfff6845e4d320e4d59b36d1572366a17
```

注意：`run_e1.py` 的哈希对应 R2 修正后的版本；补测 run 的 `git_sha` 字段为 `189b4659`（工作树基线），实际执行源码由上述哈希唯一标识。R2 修正的最终提交 SHA 即本分支 HEAD（见 Git 交付）。

## 5. 修改文件

```
experiments/p5_benchmark/rust/src/bin/e1_crypto.rs   Setup 增加 warm-up
experiments/p5_benchmark/harness/run_e1.py           传入 warm-up；新增 --setup-only；记录源码哈希
experiments/p5_benchmark/harness/common.py           harness_source_hashes()
experiments/p5_benchmark/harness/validate_results.py E1_SETUP_RETEST 校验模式
experiments/p5_benchmark/tests/test_harness_validation.py  2 项新测试
results/p5/20261211T041444Z-189b465/**               独立 Setup 补测产物
results/p5/P5_B_R1_REVIEW_CORRECTIONS.md             本报告
```

未修改：R1 两个 run 目录、`src/online_budget/**`、电路、Schema、`reports/P5_A_PERFORMANCE_PROTOCOL.md`。

## 6. 验收

```
python -m pytest experiments/p5_benchmark/tests -q
→ 13 passed

python experiments/p5_benchmark/harness/run_e1.py --setup-only --setups 10 --warmup 3
→ exit 0；results/p5/20261211T041444Z-189b465

python experiments/p5_benchmark/harness/validate_results.py --run-dir results/p5/20261211T041444Z-189b465
→ OK
```

人工核对：

- Setup 先执行 3 次不计时 warm-up，CSV 仅 10 个计时样本，样本编号 0–9。
- E2 原始 CSV 与 manifest 未改动。
- 本报告不再把路径外 Commit 计时解释为 Admission exclusive latency。

## 7. 证据等级

- **VERIFIED**：源码、Git 差异、补测目录结构、SHA256 清单。
- **REPORTED**：本地 pytest、Setup 补测实际运行及数值（尚未由审查方复跑）。
- **NOT_MEASURED / NOT_IMPLEMENTED**：`T_admission_excl`（路径内）、E3/E4/E5/E6。
