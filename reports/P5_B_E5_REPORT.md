# P5-B-E5 / E5-R1 — Storage Evaluation and Metadata Correction

**E5：READY_FOR_INDEPENDENT_REVIEW**

**E5-R1：READY_FOR_INDEPENDENT_REVIEW**

## 1. 基线与范围

| 项目 | 值 |
| --- | --- |
| E5 Parent SHA | `02835ee0cd95687acf125dd4ab043095243282c2` |
| E5 Commit | `3ed47627669829de561aa786dc88dacfdf59966a` |
| E5 Branch | `research/p5-b-e5-storage` |
| E5 Worktree | `D:\Research\worktrees\p5-b-e5-storage` |
| E5-R1 Parent | `3ed47627669829de561aa786dc88dacfdf59966a` |
| E5-R1 Branch | `research/p5-b-e5-r1-storage-metadata` |
| E5-R1 Worktree | `D:\Research\worktrees\p5-b-e5-r1-storage-metadata` |
| E5-R1 范围 | 仅修正 warm-up 与数据库体积的测量口径；不重跑实验、不改原始证据 |
| Protocol | `reports/P5_A_PERFORMANCE_PROTOCOL.md` §7.2（未修改） |
| Production code | 未修改：`src/online_budget/**`、P252 电路、Schema、Rust 共享代码均未改动 |
| E1–E4 历史结果 | 未修改 |
| E5 原始数据 | 三份 `raw_e5.csv`、315 份证明批次产物、VK、逐 Run manifest/WAL 采样均未修改 |
| R1 交付 | 修改 `analyze_e5.py`、`validate_e5.py`、`test_e5_harness.py`、本报告；新增 1 个 E5-R1 聚合目录 |
| Commit SHA / Remote HEAD | 见最终交付消息（提交无法包含自身哈希） |

E5-R1 Phase 0 门禁通过：Parent 提交存在且 Parent^ 为 `02835ee0…`；`research/p5-b-e5-r1-storage-metadata` 本地与远端均不存在；目标 Worktree 路径不存在；E5 Worktree 保持 `3ed4762…`、E4 Worktree 保持 `02835ee0…`；未执行 `clean` / `reset --hard` / `rebase` / `merge`，未复用或移动任何既有 Worktree。E5 原 Phase 0 记录：完整 Publish Root 当时尚未包含 E4 新提交，因此 E5 从包含 Parent 的同一共享对象库建树，未对 Publish Root 补对象。

## 2. 实验设计

三臂按冻结协议执行，单进程串行，共 3 组匹配实验：

| 臂 | Store | 计时 |
| --- | --- | --- |
| A0 | `NullExecutionStore(P252ExecutionStore)`，内存 no-op，不创建 `executions.db` | `T_e2e_inc` |
| A1 | `TimingExecutionStore(P252ExecutionStore)`，`try/finally` 包住完整 `super().reserve()` / `super().complete()` | `T_e2e_inc`、`T_reserve_excl`、`T_complete_excl` |
| A2 | 原样 `P252ExecutionStore` + 原样 `P252ToolRuntime.invoke()` | 仅外部 `T_e2e_inc` |

三臂均执行相同 Admission（含真实 Groth16 CLI Verify）、Registry 解析、参数检查、Handler stub、`AdmissionClock` 与 `CredentialRevocationStore`。A0 仅移除被测 ExecutionStore 持久化路径，不跳过授权验证。A1/A2 业务步骤完全一致，唯一差别是计时探针。

执行顺序轮换：Run 1 `A0→A1→A2`，Run 2 `A1→A2→A0`，Run 3 `A2→A0→A1`。

每组 Run 由已有 `e2_batch` 生成一批 proof：`count=105`、`quota=1000`、`cost=9`，`105×9=945≤1000`。每臂配置为 5 条 CSV warm-up 记录 + 100 次正式样本。**E5-R1 披露：实际每臂执行了 10 次真实 Rust Verifier warm-up 调用**——`e5_worker.py` 先执行一轮 5 次未写入 CSV 的 verifier warm-up，随后执行第二轮 5 次 verifier warm-up 并写入 `phase=warmup` 行。两轮 warm-up 都只调用 Verifier，不进入 Runtime、不触碰 Store、不消耗操作标识或预算；三臂处理方式一致，不改变正式样本匹配关系与 `A2−A0` 配对结果。三臂使用同批 Proof / VK / Setup / operation_id / Nullifier，各臂独立状态库。三臂正式样本合计 **900 次成功调用**。

## 3. 已披露偏差

1. `e2_batch` 每个 Run 重新做一次 CSPRNG one-shot test setup；VK 字节不与 E4 VK 相同，也不跨 Run 复用 Proof。E5 冻结的是同一 `p2-5-2-private-invocation-v1` 关系与 `cost=9/quota=1000` 配置，而非 VK 字节同一。这是现有共享 Rust 生成器的既有行为，未改 Rust 代码。
2. A0 仍保留 `AdmissionClock` 与 `CredentialRevocationStore` 的 SQLite 行为；`A2−A0` 只能称为 **ExecutionStore 持久化路径总增量**，不得归因于某一条 SQL 或某一种磁盘操作。
3. `A2−A1` 不作为 Store 成本或 Runtime 胶水成本；A1/A2 差异可能低于计时噪声。
4. 数据库逻辑文件增长与 WAL 峰值是存储开销观测指标，不等同于物理写入放大。
5. Runtime 不执行 Prove；所有 Proof 在测量前生成，Prove 成本不进入 `T_e2e_inc`。
6. 单次 Windows 桌面环境，未做 CPU pinning 或后台负载隔离；电源计划记录在 `env.yaml`。
7. E5-R1 口径修正：原报告/原始 manifest 中的 `warmup=5` 只表示 CLI 参数与写入 CSV 的记录数；实际每臂有 10 次 verifier warm-up，其中 5 次未记录。因原始 Run 记录属于证据，本次不改写原 manifest，而在 R1 聚合摘要中显式披露。
8. E5-R1 口径修正：原始 `before_measured` 字段是在 Worker 结束后写入，并非正式测量前独立快照。R1 聚合已移除 `db_growth_bytes_per_op` 等无依据字段，且不对正式测量窗口内的数据库增长作结论。

## 4. 执行命令

```text
cargo build --release --manifest-path experiments/p5_benchmark/rust/Cargo.toml
cargo build --release --manifest-path experiments/p3_a_runtime_proof_admission/Cargo.toml --bin p3-a-runtime-proof-admission
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/run_e5.py
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/validate_e5.py --all
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/analyze_e5.py
REM E5-R1: analyze_e5.py 默认输出新的 *-e5-r1-aggregate 目录，不覆盖原 E5 聚合
python -m pytest experiments/p5_benchmark/tests -q
python -m pytest experiments/p5_benchmark/tests/test_e5_harness.py -q
git diff --check
git status --short
```

## 5. 环境

三个 Run 的 `env.yaml` 与 `command_history.txt` 均已随 Run 目录交付。测试环境为 Windows 11、Intel i7-14700、Python 3.14.7、Rust 1.98.1、SQLite 3.50.4、arkworks 0.5.0。Windows `powercfg` 输出存在本地编码问题，采集器在未修改共享 `collect_environment.py` 的前提下将该字段记为 `unknown`；不把不可读字段伪装成具体电源计划。

## 6. 样本完整性与状态一致性

| Run | 顺序 | A0/A1/A2 正式样本 | 成功 | 状态一致性 |
| --- | --- | --- | --- | --- |
| 1 | A0→A1→A2 | 100 / 100 / 100 | 300 / 300 | A0 no-op 计数正确；A1/A2 DB 与预算一致 |
| 2 | A1→A2→A0 | 100 / 100 / 100 | 300 / 300 | 同上 |
| 3 | A2→A0→A1 | 100 / 100 / 100 | 300 / 300 | 同上 |

900 个正式样本全部成功。每个 Run 内 A0/A1/A2 的 100 个 `operation_id` 集合完全匹配，臂内无重复；A1/A2 的 `execution_rows=100`、`SUCCEEDED=100`、`IN_PROGRESS=0`、distinct operation/nullifier 均为 100、`budget_consumed=900`（`100×9`）、quota 均为 1000。A0 不存在 `executions.db` 与 ExecutionStore WAL。20 ms WAL 采样器数据保存在各臂 `wal_samples.csv`。

## 7. 主要结果（单位：µs）

### 7.1 汇总（n=300 / arm）

| 指标 | A0 | A1 | A2 |
| --- | ---: | ---: | ---: |
| `T_e2e_inc` mean | 51,144.736 | 83,343.410 | 101,449.175 |
| `T_e2e_inc` p50 | 51,023.400 | 81,684.100 | 95,095.900 |
| `T_e2e_inc` p95 | 64,441.800 | 123,070.800 | 142,555.800 |
| `T_reserve_excl` mean | no-op 100 次 | 15,924.194 | 不插入探针 |
| `T_complete_excl` mean | no-op 100 次 | 16,370.372 | 不插入探针 |

A1 的 Reserve 与 Complete 独立计时合计约 32,294.566 µs/调用（仅作两个叶子节点之和的描述，不再叠加到 A1 `T_e2e_inc`）。它们说明真实持久化 Store 的两个写事务路径本身占比明显，但不能把 `A2−A1` 解释为 Store 成本。

### 7.2 配对持久化路径增量

按同一 `operation_id` 配对 `A2−A0`，300 对差值：

| 指标 | 数值 |
| --- | ---: |
| n | 300 |
| mean | 50,304.439 µs |
| SD | 26,767.516 µs |
| min | 3,720.600 µs |
| p50 | 43,360.100 µs |
| p95 | 104,887.100 µs |
| p99 | 131,468.100 µs |
| p50 bootstrap 95% CI | [40,678.100, 46,651.900] µs |
| p95 bootstrap 95% CI | [96,067.400, 110,906.500] µs |

逐 Run 配对差值均值：

| Run | 顺序 | `A2−A0` mean | p50 | p95 |
| --- | --- | ---: | ---: | ---: |
| 1 | A0→A1→A2 | 68,983.052 | 64,202.300 | 123,192.000 |
| 2 | A1→A2→A0 | 39,605.477 | 35,937.100 | 73,779.600 |
| 3 | A2→A0→A1 | 42,324.788 | 40,583.600 | 71,479.700 |

Run 1 的差值显著高于 Run 2/3，说明顺序/温度或系统负载对结果有影响；因此报告以配对差值分布和 3 个 Run 的范围呈现，不把单一均值包装成稳定常数。

### 7.3 数据库与 WAL（E5-R1 修正口径）

| Run | 臂 | Worker 开始前 DB（字节） | Worker 结束后 DB（字节） | Worker 全程增长（字节） | WAL 峰值（字节，Worker 全程） | Worker 结束后 WAL（字节） |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | A0 | 0（不存在） | 0（不存在） | 0 | 0（无 ExecutionStore WAL） | 0 |
| 1 | A1 | 0（不存在） | 69,632 | 69,632 | 24,752 | 0 |
| 1 | A2 | 0（不存在） | 69,632 | 69,632 | 32,992 | 0 |
| 2 | A0 | 0（不存在） | 0（不存在） | 0 | 0（无 ExecutionStore WAL） | 0 |
| 2 | A1 | 0（不存在） | 69,632 | 69,632 | 32,992 | 0 |
| 2 | A2 | 0（不存在） | 69,632 | 69,632 | 24,752 | 0 |
| 3 | A0 | 0（不存在） | 0（不存在） | 0 | 0（无 ExecutionStore WAL） | 0 |
| 3 | A1 | 0（不存在） | 69,632 | 69,632 | 24,752 | 0 |
| 3 | A2 | 0（不存在） | 69,632 | 69,632 | 32,992 | 0 |

口径说明：Worker 开始前快照取自原始 `run_manifest.json` 的 `before_warmup`；Worker 结束后快照取自 `after_measured`，该字段是在 `subprocess.run()` 返回后才写入。WAL 峰值来自进程侧 close-probe 与 20 ms 采样器，覆盖**整个 Worker 执行期间**（含 verifier warm-up 与正式测量），不是正式测量窗口的独立峰值。Worker 结束后 WAL 为 0。

E5-R1 已删除没有依据的 `696.32 B/op`。本轮**没有独立采集正式测量开始前的数据库快照**；原始 `before_measured` 实际是 Worker 结束后的快照。因此不对正式测量窗口内的数据库增长作结论，也不将其解释为每次调用的物理增量。上表 69,632 B 是 Worker 全程逻辑文件大小变化，包含 schema 初始化，不等同于操作系统或硬件层写入放大。

## 8. 结论

1. 在同一 Admission / Groth16 / Registry / Handler / 参数与操作标识下，ExecutionStore 持久化路径带来显著端到端增量：配对 `A2−A0` 的 p50 为 43.360 ms，均值为 50.304 ms。
2. A1 显示 Reserve 与 Complete 的独立耗时均处于毫秒量级，均值分别约 15.924 ms 与 16.370 ms；它们支持“SQLite 写事务路径是主要压力之一”的判断。
3. `A2−A0` 是持久化路径总增量，不精确归因到某一条 SQL、WAL fsync 或文件系统层；本实验没有独立计时器分离锁等待或磁盘写入。
4. Run 间波动明显，尤其 Run 1；论文中应报告 3 组 Run 的范围与配对分布，不应只给一个汇总差值。
5. A1/A2 端到端结果非常接近，特别是 Run 2/3；这符合“探针开销低于整体噪声”的边界，不能拿 `A2−A1` 做成本解释。
6. 存储侧只能报告 Worker 全程的数据库逻辑文件变化与 WAL 峰值；由于未采集正式测量前独立快照，不能对正式测量窗口内的数据库增长下结论，也不报告每操作增长。

## 9. 交付与验收

- 3 个 E5 Run 目录（原样保留）：原始逐操作 CSV、各臂 `wal_samples.csv`、DB 文件、Proof/VK、manifest、env、命令历史、SHA256SUMS。
- 1 个原 E5 聚合目录（原样保留）：配对差值 CSV、臂级/池化统计、数据库观测、输入哈希、SHA256SUMS。
- 1 个新增 E5-R1 聚合目录：配对结果与性能统计保持不变；追加 warm-up 实际执行披露、修正后的 Worker 级存储 CSV、输入哈希与 SHA256SUMS。
- `validate_e5.py --all`：同时校验原 E5 聚合与新增 E5-R1 聚合；专项断言检查 warm-up 披露和存储字段口径。
- `pytest experiments/p5_benchmark/tests -q`：48 passed。
- `pytest experiments/p5_benchmark/tests/test_e5_harness.py -q`：11 passed。
- `git diff --check` 与 `git status --short`：见交付消息。

## 10. E5-R1 修订清单

1. 未重跑 900 次正式调用，未改动三份 `raw_e5.csv`、315 份 proof 批次产物、VK、逐 Run manifest/WAL 采样、E1–E4 结果、生产代码或 P5-A 协议。
2. 报告披露每臂实际 10 次 verifier warm-up，其中 5 次未写入 CSV；性能配对结果不受影响。
3. 新聚合脚本把存储字段改为 Worker 开始/结束大小与 Worker 全程 WAL 峰值，删除 `db_growth_bytes_per_op` 等无依据字段；明确未采集正式测量前快照，故不对测量窗口内增长作结论。
4. 原 E5 聚合目录保留为历史证据，修订结果作为新的 E5-R1 聚合产物保存。

**E5-R1 完成后停止；不合并、不修改 main、不启动 E6、不改生产代码。**
