# P5-B-E3 — Repeated-Call Cost Evaluation

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 基线与范围

| 项目 | 值 |
| --- | --- |
| Parent SHA | `60ddb6d86cbce0f2711cfbbaf5b21d933b9caa51` |
| Branch | `research/p5-b-e3-repeated-call` |
| Worktree | `../worktrees/p5-b-e3-repeated-call` |
| Protocol | `reports/P5_A_PERFORMANCE_PROTOCOL.md`（未修改） |
| Production code | 未修改（`src/online_budget/**`、电路、Schema、VK 均未动） |
| P5-A 冻结协议 | 未修改 |
| R1/R2/R3 历史结果、E1/E2 原始数据 | 未修改 |
| E4 / E5 / E6 | 未启动 |
| 本次修订 | P5-B-E3-R1：修正 E3-Prove 的 `k` 语义口径；**未重跑测量、未改任何原始 CSV / manifest / proof / VK** |
| Commit SHA / Remote HEAD | 见交付消息（提交无法包含自身哈希） |

## 2. 实验实现

两组测量在**不同进程、不同脚本**中执行，原始数据目录互不交叉：

| 项目 | E3-Runtime | E3-Prove |
| --- | --- | --- |
| Harness | `experiments/p5_benchmark/harness/run_e3_runtime.py` | `experiments/p5_benchmark/harness/run_e3_prove.py` |
| Proof 来源 | `e2_batch` 预生成，Runtime 内**不执行** `prove()` | 每次调用即 `e1_crypto prove` |
| Setup | 每个 run 由 `e2_batch` 执行一次测试 Setup | **全部 9 个 run 共享同一个 Setup 与 Proving Key** |
| 数据库 | 每个 run 全新 `clock.db` / `revocations.db` / `executions.db` | 不涉及数据库 |
| warm-up | 每 run 前 5 次（不计入统计） | 每 run 前 3 次（不计入统计） |
| 有效样本 | 每 run 100，每 k 300 | 每 run 100，每 k 300 |
| `k` 的含义 | **连续调用序列长度**：样本按 `sample // k` 分组，序列边界的累计 Verify 清零 | **采集区块标签**：只标识数据采集的时间窗口，不改变 Prove 工作负载 |
| 记录 | `T_e2e_inc`、`T_verify_cli`、`T_reserve`、`T_complete`、DB/WAL、累计成本 | `T_prove`、累计成本 |

- E3-Runtime 每次调用消耗 `cost=9`，每 run 105 次调用（5 warm-up + 100 测量）× 9 = 945 ≤ `quota=1000`，预算不耗尽、无拒绝样本。
- 每个 run 的每份 proof 由 `e2_batch <out> <count> <tag_offset>` 生成，`operation_tag = BASE_TAG + offset + local`；`offset = (k*10 + run_index) * 1000`，因此 900 次成功调用的 `operation_id` 全局唯一，Nullifier 亦唯一（两者由同一 tag 派生）。
- `T_verify_cli` 是 Admission 内部阶段，**不与 `T_e2e_inc` 相加**；`T_e2e_inc` 已包含它。
- 统计口径沿用 P5-A：nearest-rank 分位数、10,000 次 bootstrap 95% CI（seed 20261211）、不剔除离群点。

### 2.1 两组实验的 `k` 语义必须区别对待

| 系列 | `k` 的语义 | 可否做 k 效应分析 |
| --- | --- | --- |
| E3-Runtime | 连续调用序列的长度：100 个样本按 `sample // k` 划分为 `100/k` 个序列，序列内累计 Verify 成本，序列边界清零 | 仅作**无趋势诊断**（每个 k 的调用代码路径完全相同，k 只决定分组方式） |
| E3-Prove | 采集区块标签：k=1/10/50 是三个独立的采集时间窗口，各含 3 run × 100 样本；Setup、Proving Key、`prove()` 参数与流程在三个区块完全相同 | **不可**。区块间差异只能解释为时段/负载波动，不能解释为 k 对 Prove 性能的影响 |

因此本报告**不提供** `T_prove ~ k` 的拟合，只提供三个区块各自的统计与区块间离散度（见 §6）。

## 3. 环境（实测）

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
cold_or_warm: warm（二进制约预先构建）
```

## 4. E3-Runtime 结果

Pooled：每个 k 合并 3 个 run 共 300 个成功样本（单位 µs）。

| k | 指标 | n | mean | SD | min | p50 | p95 | p99 | max | p50 CI95 | p95 CI95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `T_e2e_inc` | 300 | 34,844.887 | 4,959.005 | 29,682.5 | 33,682.1 | 44,122.1 | 47,202.1 | 97,323.9 | [33,498.5, 33,803.6] | [40,458.5, 45,945.5] |
| 1 | `T_verify_cli` | 300 | 14,123.975 | 790.109 | 11,313.1 | 14,164.9 | 15,357.9 | 16,258.7 | 17,248.2 | [14,066.7, 14,233.5] | [15,073.6, 15,820.0] |
| 1 | `T_reserve` | 300 | 6,936.160 | 3,784.588 | 4,605.6 | 5,572.1 | 14,834.7 | 19,856.7 | 41,483.2 | [5,530.2, 5,623.5] | [12,200.2, 17,939.1] |
| 1 | `T_complete` | 300 | 4,683.281 | 1,789.077 | 3,958.2 | 4,451.0 | 4,907.5 | 11,238.7 | 31,013.7 | [4,407.8, 4,470.4] | [4,841.5, 5,188.9] |
| 10 | `T_e2e_inc` | 300 | 36,486.864 | 7,614.435 | 30,261.3 | 33,913.0 | 45,218.3 | 63,850.0 | 103,144.2 | [33,742.9, 34,128.7] | [44,026.9, 45,896.5] |
| 10 | `T_verify_cli` | 300 | 14,032.655 | 708.864 | 11,946.2 | 14,049.4 | 14,960.9 | 15,776.0 | 17,724.2 | [13,972.1, 14,102.3] | [14,842.8, 15,168.6] |
| 10 | `T_reserve` | 300 | 8,490.418 | 5,591.881 | 4,448.3 | 5,736.3 | 17,329.5 | 33,645.5 | 49,738.9 | [5,637.8, 5,850.1] | [16,825.3, 17,978.4] |
| 10 | `T_complete` | 300 | 4,862.343 | 3,003.042 | 4,045.6 | 4,481.0 | 5,121.7 | 11,172.0 | 43,848.7 | [4,447.6, 4,509.2] | [4,922.9, 5,245.8] |
| 50 | `T_e2e_inc` | 300 | 34,431.416 | 5,806.294 | 30,000.6 | 33,610.2 | 39,890.2 | 45,450.6 | 92,024.1 | [33,408.3, 33,724.9] | [36,927.9, 40,673.1] |
| 50 | `T_verify_cli` | 300 | 14,090.357 | 777.235 | 11,829.6 | 14,124.8 | 15,496.6 | 15,984.6 | 16,431.6 | [14,035.5, 14,190.7] | [15,156.4, 15,590.8] |
| 50 | `T_reserve` | 300 | 6,429.134 | 4,232.168 | 4,431.9 | 5,565.8 | 11,723.6 | 15,134.3 | 50,687.3 | [5,514.8, 5,625.8] | [7,439.6, 12,247.6] |
| 50 | `T_complete` | 300 | 4,726.726 | 1,686.905 | 4,028.0 | 4,487.9 | 4,955.5 | 11,259.6 | 21,992.2 | [4,463.6, 4,517.6] | [4,874.2, 5,075.6] |

### 4.1 每次调用延迟随 k 的变化

| k | `T_e2e_inc` p50 | 相对 k=1 | `T_reserve` p50 | `T_complete` p50 |
| --- | --- | --- | --- | --- |
| 1 | 33,682.1 | — | 5,572.1 | 4,451.0 |
| 10 | 33,913.0 | +0.69% | 5,736.3 | 4,481.0 |
| 50 | 33,610.2 | −0.21% | 5,565.8 | 4,487.9 |

结论：在 k=1/10/50 之间，单次端到端延迟的 p50 差异 ≤ 0.7%，落在 3 次 run 的波动范围内（见 §7），
**没有可检测的随 k 增长的每次调用开销**。p95/p99 的差异由后台负载长尾驱动（k=10 的 run2 为异常 run，
未剔除，见 §7），不构成趋势。

### 4.2 Verify 成本随 k 的变化

| k | `T_verify_cli` p50 | 占 `T_e2e_inc` p50 | p95 | p99 |
| --- | --- | --- | --- | --- |
| 1 | 14,164.9 | 42.1% | 15,357.9 | 16,258.7 |
| 10 | 14,049.4 | 41.4% | 14,960.9 | 15,776.0 |
| 50 | 14,124.8 | 42.0% | 15,496.6 | 15,984.6 |

Verify 成本与调用规模无关（p50 差异 < 1%），始终占端到端延迟约 42%。

### 4.3 累计 Verify 成本与连续调用序列

逐 run 对 `cum_verify_us` 关于样本序号做最小二乘：

| k | run1 斜率 | run2 斜率 | run3 斜率 | 线性 R²（run1） |
| --- | --- | --- | --- | --- |
| 1 | 14,058.9 | 14,097.1 | 14,201.0 | 0.999958 |
| 10 | 14,282.6 | 13,957.3 | 13,933.5 | 0.999909 |
| 50 | 13,996.2 | 14,241.9 | 13,988.9 | 0.999930 |

- 累计 Verify 成本与成功调用数呈**严格线性**（R² > 0.9999），斜率即每次 Verify 边际成本（约 14.1 ms）。
- 每 run 100 次调用的累计 Verify 成本：1,390,960.5 – 1,423,072.0 µs（约 1.40 s）。
- 按 k 分段的「每个连续调用序列」累计 Verify 成本（序列内求和，序列边界清零）：

| k | 序列数/run | 每序列累计 Verify 均值 | run1 / run2 / run3 |
| --- | --- | --- | --- |
| 1 | 100 | 14,124.0 | 14,133.2 / 14,052.4 / 14,186.3 |
| 10 | 10 | 140,326.6 | 142,307.2 / 139,096.1 / 139,576.4 |
| 50 | 2 | 704,517.9 | 700,341.5 / 710,610.6 / 702,601.6 |

序列累计成本与 k 成正比（k × 14.1 ms），即**不存在批量摊薄，也不存在超线性增长**。

### 4.4 数据库与 WAL

| 项目 | 值（9 个 run 完全一致） |
| --- | --- |
| `executions.db` 首次采样 | 24,576 B |
| `executions.db` 末次采样 | 77,824 B |
| 单 run 净增（105 次调用） | +53,248 B（约 507 B/调用，阶梯式页分配，共 11 个尺寸台阶） |
| `db/` 目录合计 | 49,152 B → 102,400 B |
| 调用后 `-wal` 文件 | 0 B（每次调用后均被 checkpoint 并删除） |
| 关闭前 `-wal` 峰值 | 32,992 B（9 个 run 的每次调用完全相同） |
| 每次调用的连接关闭探针数 | 2（reserve 一次、complete 一次） |

- Store 每次操作打开并关闭一个 SQLite 连接，`journal_mode=WAL` 的 WAL 在最后一个连接关闭时被 checkpoint 并删除，
  因此**调用之间不存在残留 WAL 增长**；`wal_peak_bytes` 由 harness 在 `close()` 前即时 stat 得到（生产代码未改）。
- 数据库增长是阶梯式的（每次扩展 4–8 KB 页）。按「本次调用是否触发 DB 页增长」分组比较 `T_reserve`：

| 分组 | n | mean | median | p95 |
| --- | --- | --- | --- | --- |
| 触发页增长 | 90 | 8,287 | 5,693 | 17,784 |
| 未触发增长 | 783 | 7,227 | 5,598 | 15,971 |

页分配事件使 `T_reserve` 中位数上升约 1.7%（95 µs），落在长尾噪声内，**不构成随调用规模累积的额外开销**。

### 4.5 吞吐

| k | 端到端吞吐（1 / mean `T_e2e_inc`） | Verify 专用吞吐 |
| --- | --- | --- |
| 1 | 28.7 次/秒 | 70.8 次/秒 |
| 10 | 27.4 次/秒 | 71.3 次/秒 |
| 50 | 29.0 次/秒 | 71.0 次/秒 |

吞吐与 k 无关；k=10 的低值来自 §7 的异常 run2。

## 5. E3-Prove 结果（三个采集区块）

9 个 run 共享**同一个 Setup 与 Proving Key**（`bundle_manifest.json`），Setup 耗时 330,038.3 µs（测量一次，不计入 `T_prove`）。
Pooled：每个区块合并 3 个 run 共 300 个样本（单位 µs）。

> **`k` 语义（R1 修正）**：E3-Prove 的 k=1/10/50 **不表示 Prove 工作负载的变化**，只表示三个先后执行的采集区块。
> 三个区块的 Setup、Proving Key、`prove()` 参数与执行流程完全相同，`--k` 仅用于 run 标识、summary 与 manifest。
> 因此下表按「区块」解读，区块间差异只能归因于采集时段与共享桌面的后台负载。

| 区块（k） | n | mean | SD | min | p50 | p95 | p99 | max | p50 CI95 | p95 CI95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 300 | 399,334.4 | 8,889.3 | 383,699.5 | 398,026.0 | 415,929.6 | 424,019.5 | 445,220.7 | [396,806.8, 399,106.2] | [411,692.4, 418,184.3] |
| 10 | 300 | 417,126.0 | 16,999.4 | 381,451.1 | 421,257.9 | 442,952.8 | 456,848.2 | 467,211.9 | [419,529.2, 422,548.8] | [437,147.6, 445,502.7] |
| 50 | 300 | 407,147.8 | 14,430.6 | 376,528.6 | 404,144.4 | 436,143.8 | 444,459.8 | 453,177.4 | [402,346.8, 405,953.5] | [431,564.2, 438,412.7] |

| 区块（k） | 累计 Prove 成本（100 次） | 累计斜率（µs/样本，3 run） | 吞吐（Prove/秒） |
| --- | --- | --- | --- |
| 1 | 40,485,970.9 | 398,156.9（393,851.2 / 399,263.7 / 401,355.9） | 2.50 |
| 10 | 40,897,016.8 | 415,564.5（395,439.5 / 426,243.5 / 425,010.6） | 2.40 |
| 50 | 41,667,826.4 | 406,614.9（395,348.1 / 405,125.7 / 419,370.9） | 2.46 |

- 区块间离散度：p50 极差 23,231.9 µs（占三区块均值 5.697%），区块间 CV 2.953%；p50 从 398.0 → 421.3 → 404.1 ms 并非单调，
  说明差异是时段性的，**不能解释为 k 的趋势**。
- 累计 Prove 成本与样本数严格线性（斜率 ≈ 每次 `T_prove` 均值），单次 Prove 约 0.40 s，是 Verify（14.1 ms）的约 28 倍。
- 本组不涉及 Runtime、SQLite、WAL 或 Store，**不得据此推断存储开销**。

## 6. 线性拟合与解释边界

### 6.1 E3-Runtime（序列长度诊断，非因果）

| 拟合 | 斜率 | 截距 | R² | 解释 |
| --- | --- | --- | --- | --- |
| `T_e2e_inc` p50 ~ 序列长度 | −3.32 µs / k 单位 | 33,802.6 | 0.30 | 无趋势；斜率由噪声决定 |
| `T_verify_cli` p50 ~ 序列长度 | +0.003 µs / k 单位 | 14,113.0 | 0.000002 | 完全平坦 |
| `T_reserve` p50 ~ 序列长度 | −1.38 µs / k 单位 | 5,652.9 | 0.14 | 无趋势 |
| 累计 Verify ~ 调用序号 | ≈ 14.1 ms / 次 | ≈ 0 | > 0.9999 | 严格线性累计 |
| 累计 Prove ~ 样本序号 | ≈ 0.40 s / 次 | ≈ 0 | > 0.999 | 严格线性累计（与 k 无关） |

### 6.2 E3-Prove（区块间离散，无 k 拟合）

原报告中的 `T_prove p50 ~ k` 拟合已在 R1 中**删除**，不再作为 k 效应分析。替代统计（`summary.json.prove_block_spread`）：

| 统计 | 值 |
| --- | --- |
| 三区块 p50 | 398,026.0 / 421,257.9 / 404,144.4 µs |
| 极差 | 23,231.9 µs |
| 极差占均值 | 5.697% |
| 区块间 CV | 2.953% |

### 6.3 解释边界

1. E3-Runtime 的 k 是**连续调用序列长度**：它只改变分组方式，不改变单次调用的代码路径；「斜率≈0」用于排除序列长度带来的规模效应，
   **不能**解释为「k 对性能有因果影响」。
2. E3-Prove 的 k 是**采集区块标签**：三个区块是先后执行的三个时间窗口，Prove 工作负载完全相同；任何区块间差异都归因于时段负载，
   **不存在可估计的 k 效应**，因此不再给出任何 `T_prove ~ k` 斜率或 R²。
3. 三点拟合的 R² 对噪声极敏感，仅用于判断「是否存在单调趋势」，不作为预测模型。
4. 累计成本斜率的线性是构造性的（累计和），其价值在于给出边际成本与可复算基准，而非拟合优度。

## 7. 三次独立 run 的波动（不剔除离群点）

| 指标 | 区块 k=1 的 run p50 | 区块 k=10 的 run p50 | 区块 k=50 的 run p50 | run 间 CV |
| --- | --- | --- | --- | --- |
| `T_e2e_inc` | 33,168.1 / 35,565.7 / 33,457.6 | 33,798.9 / **43,174.4** / 33,187.2 | 33,396.2 / 33,993.4 / 33,343.9 | 3.84% / 15.24% / 1.07% |
| `T_verify_cli` | 14,065.9 / 14,118.3 / 14,233.5 | 14,218.8 / 13,963.8 / 13,977.2 | 14,062.0 / 14,236.9 / 14,022.9 | 0.61% / 1.02% / 0.81% |
| `T_reserve` | 5,466.3 / 7,555.4 / 5,524.5 | 5,610.9 / **15,211.0** / 5,491.7 | 5,600.5 / 5,655.5 / 5,494.6 | 19.24% / 63.59% / 1.47% |
| `T_prove` | 393,178.7 / 398,674.2 / 400,918.5 | 394,811.5 / 425,173.6 / 424,453.9 | 394,828.5 / 405,256.3 / 421,005.1 | 1.00% / 4.18% / 3.24% |

- 唯一显著异常：**E3-Runtime k=10 的 run2**（`20261211T043628Z-60ddb6d-e3r-k10-run2`），`T_e2e_inc` p50 43.2 ms、
  `T_reserve` p50 15.2 ms，其余指标正常（`T_verify_cli` 13.96 ms 处正常区间）。该 run 发生在 k=10 区块中段，
  与该时段共享桌面的后台负载一致；**未剔除、未重跑替换**，如实计入 pooled 统计（因此 k=10 的 p99 与 SD 偏高）。
- 其余 run 的 `T_e2e_inc` run 间 CV 为 1.1%–3.8%，`T_verify_cli` 为 0.6%–1.0%，属稳定区间。
- E3-Prove 的 k=10 区块整体偏高（run 内 CV 4.18%），同为时段性负载，未做替换；该差异按区块间波动解读，不作 k 效应。

## 8. 原始数据位置

E3-Runtime（9 个 run）：

```
results/p5/20261211T043245Z-60ddb6d-e3r-k1-run1
results/p5/20261211T043338Z-60ddb6d-e3r-k1-run2
results/p5/20261211T043433Z-60ddb6d-e3r-k1-run3
results/p5/20261211T043535Z-60ddb6d-e3r-k10-run1
results/p5/20261211T043628Z-60ddb6d-e3r-k10-run2
results/p5/20261211T043724Z-60ddb6d-e3r-k10-run3
results/p5/20261211T043823Z-60ddb6d-e3r-k50-run1
results/p5/20261211T043917Z-60ddb6d-e3r-k50-run2
results/p5/20261211T044011Z-60ddb6d-e3r-k50-run3
```

E3-Prove（9 个 run + 1 个共享 Setup bundle）：

```
results/p5/20261211T045254Z-60ddb6d-e3p-bundle        # 共享 Setup / VK / bundle_manifest.json
results/p5/20261211T045254Z-60ddb6d-e3p-k1-run1
results/p5/20261211T045344Z-60ddb6d-e3p-k1-run2
results/p5/20261211T045433Z-60ddb6d-e3p-k1-run3
results/p5/20261211T045527Z-60ddb6d-e3p-k10-run1
results/p5/20261211T045617Z-60ddb6d-e3p-k10-run2
results/p5/20261211T045709Z-60ddb6d-e3p-k10-run3
results/p5/20261211T045806Z-60ddb6d-e3p-k50-run1
results/p5/20261211T045855Z-60ddb6d-e3p-k50-run2
results/p5/20261211T045945Z-60ddb6d-e3p-k50-run3
```

聚合（由 `analyze_e3.py` 从上述原始 CSV 复算）：

```
results/p5/20261211T060923Z-588b1fb-e3-aggregate
├── runtime_runs.csv        # 每 run × 每指标统计（含累计、DB、WAL、序列）
├── runtime_pooled.csv      # 每 k 合并 300 样本统计
├── runtime_cumulative.csv  # 逐次 db/wal/累计 verify/序列累计
├── prove_runs.csv          # 每区块（k）每 run 统计
├── prove_pooled.csv        # 每区块合并 300 样本统计
├── prove_cumulative.csv
├── summary.json            # 语义声明 + runtime 拟合 + prove 区块离散度
├── inputs_sha256.json      # 所有输入的 SHA256
└── SHA256SUMS.txt
```

`summary.json` 的 `series_semantics` 显式声明两组 k 语义；`fits` 只含 E3-Runtime 的序列长度诊断，
`prove_block_spread` 给出三区块 p50 极差/离散度且**不含任何 `slope_us_per_k`**。原始 run 目录与 CSV 未被 R1 修改。

每个 run 目录均含原始 CSV（`raw_e3_runtime.csv` + `raw_e3_sizes.csv` 或 `raw_e3_prove.csv`）、`summary.json`、`env.yaml`、
`command_history.txt`、`run_manifest.json`（含 `harness_source_sha256`、VK/PK/batch manifest 哈希、deviations）、
`SHA256SUMS.txt`；E3-Runtime 的 run 另含 `artifacts/`（预生成 proof 与 VK）与 `db/`。

## 9. 验收命令与结果

```
python -m pytest experiments/p5_benchmark/tests -q
→ 22 passed（E3 新增 k 语义测试 4 项）

python experiments/p5_benchmark/harness/run_e3_runtime.py --k 1      → 3 run 目录，exit 0（E3 原始运行，R1 未重跑）
python experiments/p5_benchmark/harness/run_e3_runtime.py --k 10     → 3 run 目录，exit 0
python experiments/p5_benchmark/harness/run_e3_runtime.py --k 50     → 3 run 目录，exit 0
python experiments/p5_benchmark/harness/run_e3_prove.py --k 1 --keep-proving-key
python experiments/p5_benchmark/harness/run_e3_prove.py --k 10 --bundle-dir results/p5/20261211T045254Z-60ddb6d-e3p-bundle --keep-proving-key
python experiments/p5_benchmark/harness/run_e3_prove.py --k 50 --bundle-dir results/p5/20261211T045254Z-60ddb6d-e3p-bundle
→ 每 k 3 个 run 目录，exit 0

python experiments/p5_benchmark/harness/validate_results.py --run-dir <18 个 run 目录>
→ 18 × OK，failures = 0（R1 复跑通过，原始数据未变）

python experiments/p5_benchmark/harness/analyze_e3.py
→ results/p5/20261211T060923Z-588b1fb-e3-aggregate

git diff --check
→ 0
```

Validator 在 E3 模式下的校验内容：样本量（`T_e2e_inc`/`T_verify_cli`/`T_reserve`/`T_complete` 各 ≥100，`T_prove` ≥100）、
样本序号连续、`operation_id` 非空且唯一、`raw_e3_sizes.csv` 行数与 `T_e2e_inc` 样本一致、逐次累计 Verify 与累计端到端可由原始数据复算、
`summary.cumulative` 与原始数据一致、`summary.checks.accepted_calls` 一致、SHA256 全文件校验。

## 10. 协议偏离（均已写入各 run 的 `run_manifest.json`）

1. **E3-Prove 的 Setup 共享范围**：一个 Setup 与一个 Proving Key 由全部 3 个 k 区块、9 个 run 共享（比「每 k 一份」更严格）。
2. `T_verify_cli` 为 CLI 整体开销（进程启动 + JSON IPC，E6 模式 A），是 `T_e2e_inc` 的子阶段；未拆分 `T_process_start` / `T_protocol_io`。
3. `T_verify_cli` 用注入的 Verifier 包装测量（调用点包装），`T_reserve` / `T_complete` 用 Store 子类包装；生产代码零修改。
4. WAL 数据：Store 每次操作打开/关闭连接，WAL 在 close 时被 checkpoint 并删除，故「调用后 `wal_bytes`」恒为 0；
   另用 harness 层 `sqlite3.connect` 工厂在 `close()` 前 stat 记录 `wal_peak_bytes`（仅存在于 harness 进程，生产代码未改）。
5. 数据库尺寸分别记录 `executions.db`、整个 `db/` 目录与 `-wal` 文件；`clock.db` / `revocations.db` 逐次尺寸未单独拆分。
6. 「连续调用序列」由样本序号按 `sample // k` 划分，累计 Verify 在序列边界清零；k=1/10/50 均整除 100，无残缺序列。
7. 每个 E3-Runtime run 由 `e2_batch` 重新执行一次测试 Setup 并预生成 105 份 proof；该 Setup 与 Prove 成本**不计入** Runtime 测量。
8. 各 run 的 `run_manifest.json` 中 `git_sha` 为 Parent `60ddb6d8`（Harness 源码在测量时尚未提交），
   实际执行的源码由 `harness_source_sha256` 逐文件绑定；本提交包含的正是这些文件。
9. 测试 Setup 为一次性 CSPRNG Setup，非生产可信设置。
10. 机器为共享桌面，未做 CPU 隔离；异常样本不剔除（见 §7）。
11. 文本产物换行统一：测量时 Windows 文本写入产生 CRLF，提交前统一规范为 LF，并重算 `result_files_sha256` 与
    `SHA256SUMS.txt`；**测得的数值、样本与累计量完全未变**（已复核 §4/§5 关键统计一致）。
    Harness 的写入器已改为显式 LF（`newline="\n"`、`lineterminator="\n"`），后续运行不再需要该步骤；
    `results/p5/.gitattributes` 同时为 `*.bin` / `*.db*` 声明 binary，避免二进制 proof 被当作文本检查。
12. **E3-Prove 的 k 不是工作负载参数（R1 修正）**：`--k` 只影响 run 标识与统计分组；三个区块的 Prove 流程完全相同。
    原 `T_prove p50 ~ k` 拟合已删除，改为区块间离散度统计；原始 900 个 Prove 样本与共享 Setup/PK 证据全部保留。

## 11. 已知限制

1. 每个 k 仅 3 个 run（协议下限）；run 间波动可估计但不足以给出稳健的时段性置信区间。
2. `T_verify_cli` 含子进程启动，不能代表 Groth16 纯验证成本（E1 的 `T_verify_core` 约 2.8 ms，但不在 Runtime 进程内）。
3. WAL 峰值是在连接关闭前一刻的单点观测；`-wal` 在同一连接内的中间增长过程未逐帧记录。
4. E3-Runtime 的 proof 由 `e2_batch` 预生成，proof 与 `public_inputs` 均来自同一测试 Setup；不同 Setup 下的 Verify 成本变化未测（属 E1）。
5. 未测并发（E4）、存储三臂（E5）、端到端汇总（E6）；本文所有结论仅适用于串行、单机、warm 状态。
6. 共享 bundle 的 `bundle_manifest.json` 在复用过程中被重写（`setup_reused_for_k` 累加），其 `created_at_utc` 为首次创建时间。
7. E3-Prove 的三个区块无法分离「时段负载」与「机器状态漂移」，只能给出区块间离散度（极差 5.697%，CV 2.953%），
   不能作为 Prove 性能随任何规模参数变化的证据。

## 12. 交付确认

- E3-Runtime 与 E3-Prove 完全分离：不同脚本、不同进程、不同结果目录，无任何指标混用。
- **k 语义已区分**：Runtime 的 k 为连续调用序列长度（无趋势诊断），Prove 的 k 为采集区块标签（无 k 效应拟合）。
- k=1/10/50 均有 3 个独立 run；每 run 100 个有效样本（Runtime 另有 5 次、Prove 另有 3 次 warm-up）。
- Runtime 全程未执行 `prove()`；900 次成功调用的 `operation_id` 与 Nullifier 全局唯一。
- 数据库、目录与 WAL 逐次记录；累计成本与线性拟合可由 §8 的原始 CSV 复算。
- 18 个 run 目录 Validator 全部通过；`pytest` 22 passed；`git diff --check` = 0。
- 原始 CSV、run manifest、proof、VK、共享 bundle 与历史结果均未被 R1 修改（仅聚合产物重新生成）。
- **P5-B-E3 = READY_FOR_INDEPENDENT_REVIEW**；不启动 E4，不合并，不修改 main。
