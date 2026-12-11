# P5-B-E6 — Performance Bottleneck Decomposition

**状态：READY_FOR_INDEPENDENT_REVIEW**

## 1. 研究问题与数据范围

E6 不再运行新的 Benchmark，也不修改 Runtime、Store、Schema、电路或 Rust 代码。它把已经冻结的 E1 / E2 / E4 结果组织成一条证据链，回答三个问题：

1. 单次成功调用的时间花在哪些独立叶子节点上；
2. 并发度提高后，哪些叶子节点的尾延迟同步增长；
3. 主要性能压力来自密码学验证，还是来自状态持久化路径。

| 项目 | 值 |
| --- | --- |
| Parent SHA | `31d5e0a29b6960f9828d282d717598b7947a144b` |
| Branch | `research/p5-b-e6-bottleneck-decomposition` |
| Worktree | `D:\Research\worktrees\p5-b-e6-bottleneck-decomposition` |
| 协议 | `reports/P5_A_PERFORMANCE_PROTOCOL.md` §7.3 |
| 模式 | **模式 A**：`T_verify_cli` 作为完整叶子节点 |
| 实验类型 | 只读数据汇总与分析 |
| 新增 Benchmark | 无 |
| 生产代码 / 历史结果 | 未修改 |

冻结输入：

- E1：`results/p5/20261211T034544Z-c33599e/`
- E2：`results/p5/20261211T034629Z-c33599e/`
- E4 聚合：`results/p5/20261211T064314Z-3c836d1-e4-aggregate/`

输入目录下所有文件的 SHA256 已写入 `inputs_sha256.json`。E3 与 E5 不进入 E6 的统计计算；E5-R1 的持久化结果仅作为独立证据在解释中使用，不并入 E2 叶子占比，也不与 E4 分位数 pooling。

Phase 0 门禁通过：E5-R1 HEAD 与 Parent 一致且 clean；Parent 对象可读，Parent^ 为 `3ed4762…`；本地与远端目标分支均不存在；目标 Worktree 路径原先不存在；E5-R1 / E5 / E4 / Publish Root 的 HEAD 创建前后未改变。未执行 `clean` / `reset --hard` / `rebase` / `merge`。

## 2. 模式 A 与分解公式

E6 严格采用 §7.3 模式 A。叶子集合为：

```text
T_commit, T_verify_cli, T_admission_excl,
T_reserve_excl, T_handler, T_complete_excl, T_glue
```

逐样本派生公式：

```text
T_admission_excl = T_admission_inc − T_commit_standalone − T_verify_cli
T_reserve_excl   = T_reserve
T_complete_excl  = T_complete
T_glue           = T_e2e_inc − T_admission_inc − T_reserve − T_handler − T_complete
```

占比分母固定为 `T_e2e_inc`。逐样本重构误差最大为 `0.000000 µs`；叶子均值之和为 `35,225.175 µs`，与 `T_e2e_inc` 均值完全一致；占比总和为 `100.000%`。

`T_admission_excl` 是派生值，不是独立计时。100 个样本中有 **2 个负值**，最小为 **−1,478.000 µs**。E6 保留这两个样本，不截断为 0，不剔除离群点；因此单次调用分解按整体均值呈现，不声称每次调用的 `T_admission_excl` 都严格非负。

模式 A 不加入 `T_process_start`、`T_protocol_io` 或 `T_verify_core`，避免与 `T_verify_cli` 重复计时。现有数据也不足以对这三项做无重叠拆分。

## 3. E2 单次调用分解

E2：`n=100`，单位 µs，按 3 位小数报告。

| 叶子节点 | Mean | SD | Min | Max | p50 | p95 | E2E 占比 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `T_commit` | 8,280.340 | 331.711 | 7,897.500 | 10,656.900 | 8,242.600 | 8,626.100 | 23.507% |
| `T_verify_cli` | 14,161.909 | 876.117 | 12,204.600 | 16,350.700 | 14,100.700 | 15,691.600 | 40.204% |
| `T_admission_excl` | 762.274 | 353.325 | −1,478.000 | 1,368.500 | 780.200 | 1,234.300 | 2.164% |
| `T_reserve_excl` | 7,195.636 | 7,199.761 | 4,396.500 | 70,503.600 | 5,492.600 | 13,415.900 | 20.428% |
| `T_handler` | 1.527 | 0.593 | 1.100 | 5.700 | 1.400 | 1.900 | 0.004% |
| `T_complete_excl` | 4,804.785 | 2,862.822 | 4,079.000 | 31,977.200 | 4,378.600 | 4,907.500 | 13.640% |
| `T_glue` | 18.704 | 4.279 | 15.300 | 44.100 | 17.400 | 26.900 | 0.053% |
| **`T_e2e_inc`** | **35,225.175** | **8,710.303** | **31,051.500** | **100,413.100** | **33,414.300** | **41,931.600** | **100.000%** |

上表由 `raw_e2.csv` 逐样本派生后直接写入 `e6_single_agent_breakdown.csv`，未手工改数。

主要观察：

1. `T_verify_cli` 是最大叶子，占 **40.204%**；它是一次完整 CLI 往返，包含进程启动与协议 IO，不等同于纯 Groth16 Verify Core。
2. `T_commit` 占 **23.507%**，是第二大的确定性计算成本。
3. `T_reserve_excl + T_complete_excl` 合计占 **34.068%**，说明 ExecutionStore 的两个独立写事务路径在单次调用中已经具有显著成本。
4. `T_admission_excl`、`T_handler`、`T_glue` 合计不足 3%，不是单次调用的主要成本来源。

因此，单次调用的主要开销可概括为：**CLI 验证、承诺重算、Store Reserve/Complete**。

## 4. E4 并发下的组件趋势

E4 聚合数据来源为 `20261211T064314Z-3c836d1-e4-aggregate`，按 `c=1/2/4/8` 各 3 个 run，每 run 20 次成功调用。E6 只读取其摘要矩阵，不重新 pooling E2 样本。

| c | 成功数 | 吞吐均值 (ops/s) | 吞吐 / c=1 | E2E p95 (ms) | Verify p95 (ms) | Reserve p95 (ms) | Complete p95 (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 60 | 18.940 | 1.000× | 65.895 | 28.359 | 15.919 | 8.624 |
| 2 | 120 | 36.864 | 1.946× | 80.663 | 31.872 | 18.901 | 12.212 |
| 4 | 240 | 53.590 | 2.829× | 118.260 | 30.046 | 38.622 | 30.147 |
| 8 | 480 | 70.021 | 3.697× | 197.280 | 29.157 | 64.478 | 57.123 |

从 c=1 到 c=8：

- 吞吐提高 **3.697×**，并行效率降至约 **46.2%**；
- `T_e2e_inc` p95 增长 **2.994×**；
- `T_verify_cli` p95 仅增长 **1.028×**；
- `T_reserve` p95 增长 **4.050×**；
- `T_complete` p95 增长 **6.624×**。

这组结果表明：并发增加时，端到端尾延迟显著恶化，但 CLI 验证的尾延迟基本保持平稳；增长主要集中在 Store 的 Reserve/Complete 路径。由于 E4 未记录 `T_commit`、`T_admission_excl`、`T_handler` 叶子，E6 **不构造并发场景的完整百分比分解**，也不把 E2E 与已记录组件视为可相加的叶子集合。

E4 三 run 的成功数分别为 60 / 120 / 240 / 480，异常、超时与 SQLite busy/locked 均为 0；吞吐 run 间波动已保留在 E4 原始聚合中，E6 未把它包装成稳定常数。

## 5. 密码学与 Runtime 开销的边界

E1 只作为量级参考，不加入 E2 叶子，也不与 E4 pooling：

| E1 指标 | n | Mean (µs) | p50 (µs) | p95 (µs) |
| --- | ---: | ---: | ---: | ---: |
| `T_setup` | 10 | 333,021.640 | 331,216.400 | 337,798.800 |
| `T_prove` | 30 | 415,266.003 | 414,111.100 | 432,296.700 |
| `T_verify_core` | 30 | 2,888.953 | 2,823.100 | 3,157.100 |
| `T_verify_cli` | 30 | 13,840.453 | 13,816.300 | 14,511.600 |

边界说明：

1. Setup 与 Prove 在 Runtime `invoke()` 之外发生，不计入 `T_e2e_inc`。
2. 模式 A 的 `T_verify_cli` 是完整叶子，包含子进程启动、参数传输、JSON 编解码与验证核心；`T_verify_core` 是 E1 的独立进程内参考值，不能再次加入 E2 分解。
3. 因此，单次调用中约 40% 的成本是“CLI 验证路径”，不能直接解读为“Groth16 数学核心占 40%”。
4. E4 中 Verify p95 随并发近似不变，说明在该工作负载与并发范围内，验证路径不是尾延迟扩展的主要来源。

## 6. 主要瓶颈判断

### 6.1 单次执行

单次成功调用中，`T_verify_cli` 单独占 40.204%；`T_commit` 占 23.507%；`T_reserve_excl + T_complete_excl` 占 34.068%。这三类合计约 97.8%，构成主要时间开销。

### 6.2 并发扩展

并发度从 1 提升到 8 时，吞吐增长但线性效率下降；`T_verify_cli` p95 基本稳定，而 `T_reserve` 与 `T_complete` 的 p95 分别增长 4.05× 与 6.62×，`T_e2e_inc` p95 增长 2.994×。

据此可以判断：**当前并发场景的主要性能压力位于 ExecutionStore 持久化与状态提交相关路径，而不是 Groth16 验证本身。** 这是有数据支持的瓶颈定位，不是对 SQLite 内部锁等待、WAL fsync 或磁盘写入放大根因的最终证明。E6 没有独立计时器分离锁等待时间。

E5-R1 作为独立证据：A0/A2 配对结果显示持久化路径总增量显著，但 E6 未把 E5 的 `A2−A0` 差值并入 E2 的叶子占比，也未用 E5 的数据库逻辑文件大小变化解释 E4 的尾延迟倍数。

## 7. 有效性威胁与解释边界

| 威胁或限制 | 处理 |
| --- | --- |
| Windows 子进程启动抖动 | 模式 A 把启动与 IO 包含在 `T_verify_cli`，不拆分、不重复计数 |
| 文件系统缓存不可控 | 不使用历史冷启动数据作统计比较 |
| SQLite WAL / 磁盘抖动 | E5 单独观测；E6 不归因到具体 SQL 或磁盘操作 |
| CPU 频率 / 温度漂移 | 报告三 run 范围与相对趋势，不包装为稳定常数 |
| 反病毒 / 后台负载 | 单次 Windows 桌面环境，未做严格隔离 |
| 测试 Setup 非生产 | 所有结论限定为测试 Setup 与测试 VK |
| `T_admission_excl` 派生负值 | 保留 2 个负样本，按均值分解，不宣称逐样本非负 |
| E4 叶子不完整 | 不生成并发场景的完整百分比表 |
| E2/E4 工作负载不同 | 只做机制解释，不合并统计分布 |
| 无锁等待计时器 | 不声称已精确测出 SQLite 锁等待或 fsync 成本 |
| 模式 A 边界 | CLI Verify 不等于纯密码学验证核心 |

## 8. 对论文实验部分的意义

E6 把 P5 的实验链条闭合为：

1. **E1**：Setup / Prove / Verify 独立密码学成本；
2. **E2**：单次 Runtime 调用的叶子节点分解；
3. **E3**：连续调用下的稳定性；
4. **E4**：并发吞吐与组件尾延迟趋势；
5. **E5 / E5-R1**：ExecutionStore 持久化路径增量与存储元数据边界；
6. **E6**：综合瓶颈定位。

论文可以据此表述：在测试 Setup 下，单次执行成本由 CLI 验证、承诺重算与 Store 写事务共同主导；并发扩展时，验证路径尾延迟近似稳定，而状态持久化路径的尾延迟显著增长，是限制扩展性的主要压力来源。该结论应保留“未精确分离锁等待”的边界声明。

## 9. 交付与验收

E6-only 聚合目录：

```text
results/p5/20261211T075537Z-31d5e0a-e6-aggregate/
  e6_single_agent_breakdown.csv
  e6_concurrency.csv
  e6_summary.json
  inputs_sha256.json
  command_history.txt
  SHA256SUMS.txt
```

验收：

- `validate_e6.py --all`：`OK: 1 E6 aggregates validated`
- `pytest experiments/p5_benchmark/tests -q`：59 passed
- `pytest experiments/p5_benchmark/tests/test_e6_harness.py -q`：11 passed
- `git diff --check`：通过
- 原始 E1 / E2 / E4 输入、E1–E5 报告、生产代码、P5-A 协议均未修改

**E6 完成后停止；不合并、不修改 main、不启动 P6。**
