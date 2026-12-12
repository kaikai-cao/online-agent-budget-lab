# P6-D-3 正式多 Agent 性能实验报告

本报告由 `research/p6/benchmarks/run_formal.py --mode report` 从 `benchmark_summary.json`、`benchmark_environment.json` 与 `run_manifest.json` 渲染生成，所有数值均来自原始记录，无手工填写。

## 1. 实验目标与环境

回答三个问题：单 Agent 三证明验证耗时；双 Agent 证明验证与组合验证耗时；Manifest、Authority、ExecutionBinding 等非证明组件的可测量成本。

| 项 | 值 |
| --- | --- |
| Run ID | `p6d3-20261212-a` |
| 开始时间 (UTC) | 2026-12-12T00:37:56Z |
| CPU | Intel64 Family 6 Model 183 Stepping 1, GenuineIntel |
| 逻辑核数 | 28 |
| 内存 | 31.69 GiB |
| OS | Windows-11-10.0.26320-SP0 |
| Python | 3.14.7 |
| Rust | rustc 1.98.1 (48a229cea 2026-09-01) |
| SQLite | 3.50.4 |
| 电源模式 | 电源方案 GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (平衡) |
| 后台负载 | local workstation, no deliberate load; single foreground run |

## 2. 信任材料与版本标识

| 项 | 值 |
| --- | --- |
| Harness commit | `0dcfe96fcb36f1c82dd0a65d52263214bf6a6978` |
| 执行入口 | `research/p6/benchmarks/run_formal.py` |
| 执行入口 SHA-256 | `13a9b319c7d74925e2e23b08521040202af98228299b3cafb494bd2318d8b8f5` |
| 执行入口来源 | recomputed from the git blob of the executed commit (git show 63facd1:research/p6/benchmarks/run_formal.py); the runner did not record its own digest at run time. Hash covers the repository blob content (LF line endings), which is the source of the executed script. |
| Fixture digest | `9cde1690dbb2ddffadc24f4bf956f00f2a6529144a760a62aae9bb3befd4272b` |
| CLI binary SHA-256 | `b92f86e32656652c9dd0e8492efa33f764bbb619968a9b138296cde029789e59` |
| CLI binary 路径 | `D:\Research\worktrees\p6-c-2-2-dual-group-three-proof-composition\experiments\p2_5_1_web_proof_adapter\target\release\p2-5-1-proof-verify-cli.exe` |
| CLI 构建时间 | 2026-12-11T13:12:52Z |

## 3. 实验矩阵与执行次数

| 组 | 迭代 | 计入样本 | 状态统计 | 配对 |
| --- | --- | --- | --- | --- |
| D-03 | 106 | 100 | ok=100 | independent |
| D-04 | 106 | 100 | ok=100 | independent |
| D-05 | 106 | 100 | ok=100 | independent |
| D-07 | 106 | 100 | ok=100 | independent |
| D01_D02 | 106 | 100 | ok=200 | paired |
| D06_D01 | 106 | 100 | ok=200 | paired |

样本规模：counted=100，warmup=5，标注为 `target`。

## 4. 原始数据

| 文件 | SHA-256 |
| --- | --- |
| `raw/D01_D02.jsonl` | `2aa84785919a00d5dd744870575e65e7af26fc8c6381935e5083363174df0dcb` |
| `raw/D03_D04_D05_D07.jsonl` | `12cfa59a8564a6b12f36e62a70f33f51fe9a9a1d6782d27d3cf6340bf0016712` |
| `raw/D06_D01.jsonl` | `544714b25da039a6d1a2aa27c739f57d57cff1c61cc881cb4ab9a0e3052221ae` |

结果目录：`D:\Research\p6-d-3-results`。原始数据、环境记录与 summary 均不进入 Git。

## 5. 单项统计（计入样本）

| 实验 | n | P50 | P95 | Mean ± SD | Min | Max | 成功率 | 失败 | Outliers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| D-01 | 200 | 27610.700 µs | 32376.100 µs | 28183.455 µs ± 2520.883 µs | 25236.200 µs | 45435.200 µs | 1.0000 | 0 | 15 |
| D-02 | 100 | 55088.900 µs | 60519.400 µs | 55921.082 µs ± 3648.019 µs | 51658.600 µs | 77943.600 µs | 1.0000 | 0 | 3 |
| D-03 | 100 | 89.000 µs | 111.500 µs | 94.071 µs ± 10.690 µs | 85.000 µs | 146.500 µs | 1.0000 | 0 | 2 |
| D-04 | 100 | 500.100 µs | 771.200 µs | 543.026 µs ± 97.678 µs | 462.500 µs | 901.300 µs | 1.0000 | 0 | 17 |
| D-05 | 100 | 28.600 µs | 31.800 µs | 29.059 µs ± 1.429 µs | 28.100 µs | 38.000 µs | 1.0000 | 0 | 15 |
| D-06 | 100 | 58060.700 µs | 66250.600 µs | 58838.763 µs ± 3770.060 µs | 54427.400 µs | 76132.000 µs | 1.0000 | 0 | 6 |
| D-07 | 100 | 16187.600 µs | 18022.600 µs | 16398.223 µs ± 872.796 µs | 14783.900 µs | 18326.900 µs | 1.0000 | 0 | 0 |

D-01 在两个 Scope 中各独立执行一次；上表中该行为两次基线的合并（n=200），分基线数值见 §7。两个基线未复用。

## 6. D01_D02 配对分析

D-01 与 D-02 在同一 interleaved block 内交替执行，因此使用配对 bootstrap。

### D01_D02

- 分子 / 分母：D-02 / D-01
- 配对状态：`paired`
- 配对数：100
- 比值点估计：2.0233
- 比值 95% CI：[1.9966, 2.0450]
- 差值点估计：27.876 ms
- 差值 95% CI：[27.239 ms, 28.453 ms]
- bootstrap：`paired`，resamples=10000

## 7. D06_D01 配对分析

### D06_D01

- 分子 / 分母：D-06 / D-01
- 配对状态：`paired`
- 配对数：100
- 比值点估计：2.0818
- 比值 95% CI：[2.0576, 2.1009]
- 差值点估计：30.180 ms
- 差值 95% CI：[29.639 ms, 30.667 ms]
- bootstrap：`paired`，resamples=10000

### 两个独立 D-01 基线

两个 Scope 的 D-01 各自独立执行，不复用。各自 block 内的统计如下。

| 基线 | n | P50 | P95 | Mean |
| --- | --- | --- | --- | --- |
| D01_D02 | 100 | 27213.000 µs | 32314.700 µs | 27885.553 µs |
| D06_D01 | 100 | 27895.900 µs | 32376.100 µs | 28481.357 µs |

## 8. 组件成本

```
T_measured_component_sum = P50(D-03) + 2 × P50(D-04) + P50(D-05)
```

| 项 | 值 |
| --- | --- |
| P50(D-03) | 89.000 µs |
| P50(D-04) | 500.100 µs |
| P50(D-05) | 28.600 µs |
| **合计** | **1117.800 µs** |

`t_authority_lookup` 是 `t_authority` 的嵌套观测，未重复相加。D-07 是诊断性实验，不参与组件成本求和。

## 9. 失败、异常与 Outlier

本轮所有计入尝试均成功，无失败样本。

Outlier 仅标记、不剔除。排除 Outlier 的敏感性分析：

| 实验 | 剔除数 | 剩余 P50 | 剩余 Mean |
| --- | --- | --- | --- |
| D-01 | 15 | 27472.100 µs | 27608.962 µs |
| D-02 | 3 | 55087.800 µs | 55418.243 µs |
| D-03 | 2 | 89.000 µs | 93.224 µs |
| D-04 | 17 | 493.900 µs | 503.934 µs |
| D-05 | 15 | 28.500 µs | 28.567 µs |
| D-06 | 6 | 57786.700 µs | 58057.217 µs |
| D-07 | 0 | 16187.600 µs | 16398.223 µs |

## 10. 实验限制与可支持的结论

本阶段支持的结论仅限于：在上述环境、上述 fixture 与 CLI 下，D-01 … D-07 各自的可测耗时，以及两个 Scope 的配对比值与组件成本合计。

以下结论**不在**本阶段证据范围内：单个 Groth16 证明的独立验证时间；纯证明耗时或纯进程启动耗时；完整 Runtime 端到端延迟；Dispatch 成本；并发吞吐量；多于两个 Child 的扩展性；跨机器普遍性能；Halo2 与 Groth16 的性能优劣。

统计口径：仅计入 counted attempts，`first_call` 与 warm-up 全部排除；成功率的分母包含失败的计入尝试；配对被判定为不完整时整个 Scope 回退到独立 bootstrap。
