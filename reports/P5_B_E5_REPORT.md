# P5-B-E5 — Storage Evaluation

**Status: READY_FOR_INDEPENDENT_REVIEW**

## 1. 基线与范围

| 项目 | 值 |
| --- | --- |
| Parent SHA | `02835ee0cd95687acf125dd4ab043095243282c2` |
| Branch | `research/p5-b-e5-storage` |
| Worktree | `D:\Research\worktrees\p5-b-e5-storage` |
| Protocol | `reports/P5_A_PERFORMANCE_PROTOCOL.md` §7.2（未修改） |
| Production code | 未修改：`src/online_budget/**`、P252 电路、Schema、Rust 共享代码均未改动 |
| E1–E4 历史结果 | 未修改 |
| 新增文件 | E5 harness、E5 专项测试、报告、3 个 E5 Run 目录、1 个 E5 聚合目录 |
| Commit SHA / Remote HEAD | 见最终交付消息（提交无法包含自身哈希） |

Phase 0 门禁通过：Parent 提交存在且 HEAD 一致；`research/p5-b-e5-storage` 本地与远端均不存在；目标 Worktree 路径不存在；E4 Worktree 保持 `02835ee0…` 且 clean；未执行 `clean` / `reset --hard` / `rebase` / `merge`，未复用或移动任何既有 Worktree。完整 Publish Root 当时尚未包含 E4 新提交，因此 E5 从包含 Parent 的同一共享对象库建树，未对 Publish Root 补对象。

## 2. 实验设计

三臂按冻结协议执行，单进程串行，共 3 组匹配实验：

| 臂 | Store | 计时 |
| --- | --- | --- |
| A0 | `NullExecutionStore(P252ExecutionStore)`，内存 no-op，不创建 `executions.db` | `T_e2e_inc` |
| A1 | `TimingExecutionStore(P252ExecutionStore)`，`try/finally` 包住完整 `super().reserve()` / `super().complete()` | `T_e2e_inc`、`T_reserve_excl`、`T_complete_excl` |
| A2 | 原样 `P252ExecutionStore` + 原样 `P252ToolRuntime.invoke()` | 仅外部 `T_e2e_inc` |

三臂均执行相同 Admission（含真实 Groth16 CLI Verify）、Registry 解析、参数检查、Handler stub、`AdmissionClock` 与 `CredentialRevocationStore`。A0 仅移除被测 ExecutionStore 持久化路径，不跳过授权验证。A1/A2 业务步骤完全一致，唯一差别是计时探针。

执行顺序轮换：Run 1 `A0→A1→A2`，Run 2 `A1→A2→A0`，Run 3 `A2→A0→A1`。

每组 Run 由已有 `e2_batch` 生成一批 proof：`count=105`、`quota=1000`、`cost=9`，`105×9=945≤1000`。每臂 5 次 warm-up + 100 次正式样本；warm-up 仅调用真实 Rust Verifier，不进入 Runtime、不触碰 Store、不消耗操作标识或预算，与 E4 的 verifier warm-up 口径一致。三臂使用同批 Proof / VK / Setup / operation_id / Nullifier，各臂独立状态库。三臂正式样本合计 **900 次成功调用**。

## 3. 已披露偏差

1. `e2_batch` 每个 Run 重新做一次 CSPRNG one-shot test setup；VK 字节不与 E4 VK 相同，也不跨 Run 复用 Proof。E5 冻结的是同一 `p2-5-2-private-invocation-v1` 关系与 `cost=9/quota=1000` 配置，而非 VK 字节同一。这是现有共享 Rust 生成器的既有行为，未改 Rust 代码。
2. A0 仍保留 `AdmissionClock` 与 `CredentialRevocationStore` 的 SQLite 行为；`A2−A0` 只能称为 **ExecutionStore 持久化路径总增量**，不得归因于某一条 SQL 或某一种磁盘操作。
3. `A2−A1` 不作为 Store 成本或 Runtime 胶水成本；A1/A2 差异可能低于计时噪声。
4. 数据库逻辑文件增长与 WAL 峰值是存储开销观测指标，不等同于物理写入放大。
5. Runtime 不执行 Prove；所有 Proof 在测量前生成，Prove 成本不进入 `T_e2e_inc`。
6. 单次 Windows 桌面环境，未做 CPU pinning 或后台负载隔离；电源计划记录在 `env.yaml`。

## 4. 执行命令

```text
cargo build --release --manifest-path experiments/p5_benchmark/rust/Cargo.toml
cargo build --release --manifest-path experiments/p3_a_runtime_proof_admission/Cargo.toml --bin p3-a-runtime-proof-admission
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/run_e5.py
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/validate_e5.py --all
PYTHONPATH="src;tests;experiments/p5_benchmark/harness" python experiments/p5_benchmark/harness/analyze_e5.py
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

### 7.3 数据库与 WAL

| Run | A1/A2 DB 初始大小 | 正式测量前 | 测量结束 | `ΔDB_per-op` | WAL 峰值（A1 / A2） | 结束后 WAL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 69,632 | 69,632 | 696.32 B/op | 24,752 / 32,992 B | 0 |
| 2 | 0 | 69,632 | 69,632 | 696.32 B/op | 32,992 / 24,752 B | 0 |
| 3 | 0 | 69,632 | 69,632 | 696.32 B/op | 24,752 / 32,992 B | 0 |

数据库 schema 在 warm-up 阶段即创建完毕，正式测量期间逻辑文件大小未继续增长，因此这里的 `ΔDB_per-op` 是“schema 初始化后到测量结束的增量 / 100”，不是 100 次插入各自新增的物理字节。WAL 峰值来自进程侧 close-probe 与 20 ms 采样器；测量结束时 WAL 为 0。不得据此推断硬件层写入放大。

## 8. 结论

1. 在同一 Admission / Groth16 / Registry / Handler / 参数与操作标识下，ExecutionStore 持久化路径带来显著端到端增量：配对 `A2−A0` 的 p50 为 43.360 ms，均值为 50.304 ms。
2. A1 显示 Reserve 与 Complete 的独立耗时均处于毫秒量级，均值分别约 15.924 ms 与 16.370 ms；它们支持“SQLite 写事务路径是主要压力之一”的判断。
3. `A2−A0` 是持久化路径总增量，不精确归因到某一条 SQL、WAL fsync 或文件系统层；本实验没有独立计时器分离锁等待或磁盘写入。
4. Run 间波动明显，尤其 Run 1；论文中应报告 3 组 Run 的范围与配对分布，不应只给一个汇总差值。
5. A1/A2 端到端结果非常接近，特别是 Run 2/3；这符合“探针开销低于整体噪声”的边界，不能拿 `A2−A1` 做成本解释。

## 9. 交付与验收

- 3 个 E5 Run 目录：原始逐操作 CSV、各臂 `wal_samples.csv`、DB 文件、Proof/VK、manifest、env、命令历史、SHA256SUMS。
- 1 个 E5 聚合目录：配对差值 CSV、臂级/池化统计、数据库观测、输入哈希、SHA256SUMS。
- `validate_e5.py --all`：3 E5 runs validated。
- `pytest experiments/p5_benchmark/tests -q`：46 passed。
- `pytest experiments/p5_benchmark/tests/test_e5_harness.py -q`：9 passed。
- `git diff --check` 与 `git status --short`：见交付消息。

**E5 完成后停止；不合并、不修改 main、不启动 E6、不改生产代码。**
