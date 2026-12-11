# P5-A — Performance Evaluation Protocol

**Status: PROTOCOL_FROZEN_PENDING_REVIEW**

本文件只冻结性能评估协议与历史基线口径，不修改生产代码、不提前运行新 Benchmark。后续 P5-B 必须按本协议执行；任何偏离都必须在结果报告中单独记录。

## 1. 研究问题

| 编号 | 问题 | 对应实验 |
| --- | --- | --- |
| Q1 | Groth16 Setup / Prove / Verify 的耗时与分布 | E1 |
| Q2 | 单次 Agent 授权调用的 Runtime 开销 | E2 |
| Q3 | 多次调用时 Prove / Verify 成本如何变化 | E3 |
| Q4 | 并发 Agent 数增加时吞吐与延迟如何变化 | E4 |
| Q5 | SQLite 预算与防重放带来的额外开销 | E5 |
| Q6 | 主要瓶颈在密码学、Runtime 还是存储 | E6（分解） |

## 2. 历史基线（HISTORICAL，不得与新数据混组）

以下数据来自已关闭阶段，环境记录不完整或与 P5-B 运行环境不可比。**只能作为“历史参考值”，不得与新测量合并计算均值/分位数，也不得据此宣称性能回归或提升。**

| 来源 | 指标 | 数值 | 环境 / 条件 |
| --- | --- | --- | --- |
| P2-A（`experiments/p2_5_2_private_invocation_proof/results/P2_A_CIRCUIT_REPORT.md`） | Constraints | 21,329 | BLS12-381，Instance 10（9 PI + constant），Witness 21,264 |
| P2-A | Setup | 335.156 ms | release；i7-14700 / 32 GB / Windows；rustc 1.98.1；arkworks 0.5.0 |
| P2-A | Prove p50 / p95 | 409.843 / 420.017 ms | 3 次 warm-up，10 次测量 |
| P2-A | Verify p50 / p95 | 2.083 / 2.933 ms | 同上 |
| P2-A | Proof size | 192 bytes | compressed |
| P3-A（`reports/P3_A_RUNTIME_ADMISSION_REPORT.md` §14） | 完整 Admission（含 Rust 子进程） p50 / p95 | 27.943 / 28.818 ms | i7-14700，28 logical cores；Windows；rustc 1.98.1；Python 3.14.7 |
| P3-A | 仅 Groth16 verify CLI（含子进程） p50 / p95 | 17.341 / 18.386 ms | 同上 |
| P3-A | 4 项承诺重算 p50 / p95 | 16.061 / 16.784 ms | 同上 |
| P4-B1 / B2 | 功能证据（无延迟测量） | — | 多 operation 预算耗尽、多进程竞争、崩溃状态；不含性能数据 |

历史基线只用于判断“新环境数据是否在合理量级”，不用于显著性比较。

## 3. 指标定义

### 3.1 密码学指标

| 符号 | 定义 | 计时边界 |
| --- | --- | --- |
| `T_setup` | Groth16 setup 墙钟时间 | 从调用 setup 到返回 `(pk, vk)`；不含序列化 |
| `T_setup_io` | setup + VK/PK 序列化 | 仅作参考，单列 |
| `T_prove` | 单份 proof 生成 | 从 `prove()` 入口到返回；不含 witness 构造 |
| `T_verify_cli` | 一次 CLI 验证往返 | 父进程 `subprocess` 启动到退出；含进程启动、JSON 编解码 |
| `T_verify_core` | 验证核心（若 P5-B 提供进程内入口） | `verify()` 入口到返回；不含进程启动 |
| `T_process_start` | 子进程启动开销 | 父进程发起 `subprocess` 到子进程可执行入口 |
| `T_protocol_io` | 进程通信与编解码 | 参数/公开输入序列化、stdin/stdout 传输、JSON 编解码 |
| `T_proof_size` | 序列化 proof 大小 | compressed bytes |

### 3.2 Runtime 指标

| 符号 | 定义 | 计时边界 |
| --- | --- | --- |
| `T_commit` | 四项复合承诺重算 | 纯 Python 重算调用 |
| `T_admission_inc` | 完整 Admission | `admit_authorization()` 入口到返回（含 verify、时钟、撤销检查） |
| `T_admission_excl` | Admission 独立耗时 | `T_admission_inc` 扣除 `T_commit` 与 `T_verify_*` |
| `T_reserve` | Store Reserve | `reserve()` 入口到返回（含 `BEGIN IMMEDIATE`、重放与预算检查、插入） |
| `T_complete` | Store Complete | `complete()` 入口到返回；在 `invoke()` 返回前执行，**计入 `T_e2e_inc`** |
| `T_handler` | Handler 执行 | demo Handler 入口到返回（固定 stub，不做真实 IO） |
| `T_e2e_inc` | 端到端成功调用 | `runtime.invoke()` 入口到返回 |
| `T_reject` | 失败调用（重放/超额） | `invoke()` 入口到异常抛出 |

### 3.3 inclusive / exclusive 计时口径

所有复合阶段必须同时记录两种口径，禁止把嵌套耗时直接相加：

| 口径 | 定义 |
| --- | --- |
| `T_X_inc`（inclusive） | 阶段入口到返回的总耗时；包含其内部调用的子阶段 |
| `T_X_excl`（exclusive） | `T_X_inc` 扣除本协议明确列出的直接子阶段后的独立耗时 |

约定：

- `T_admission_inc` 包含 `T_commit`、撤销检查、`T_verify_core`（或 `T_verify_cli`）与时钟记录。
- `T_admission_excl = T_admission_inc − T_commit − T_verify_core`；若只提供 CLI 入口，则减去 `T_verify_cli`，并单独标注“含子进程启动与协议 IO”。
- `T_e2e_inc` 包含 Admission、Reserve、Handler、**Complete** 与 Runtime 胶水代码。源码核对：`p252_dispatch.py:225` 在 `return P252DispatchResult`（235）之前调用 `store.complete(...)`，因此 Complete 属于成功调用流程。
- 重构关系：`T_e2e_inc ≈ Σ exclusive_leaf_nodes`（`T_commit + admission_excl + reserve_excl + handler + complete_excl + verify 叶子 + glue`）。各叶子互斥、不重叠；`T_glue` 吸收未单独计量的剩余 Runtime 开销。`T_e2e_inc` 是唯一的总时间与百分比分母，**不定义独立的 `T_e2e_excl` 测量值**。
- `T_reserve`、`T_complete` 均为独立调用且无嵌套子阶段，故 `T_reserve_excl = T_reserve`，`T_complete_excl = T_complete`。
- 若 P5-B 实际调用顺序与上述源码不一致，必须以真实调用顺序为准，在结果报告中明确记录，不得按设计推断。
- 嵌套耗时图必须画成树（`T_e2e_inc → admission_inc → commit/verify`），不能把父子节点相加后当作总耗时。
- 百分比占比只允许使用 exclusive 口径或树的叶子节点；分母固定为该次测量的 `T_e2e_inc`，并报告未归类 `T_glue` 占比。

### 3.4 吞吐与并发

- 吞吐：单位时间**成功** operation 数（ops/s），另单列拒绝数。
- 并发度：独立 `spawn` 进程数 `c ∈ {1,2,4,8}`，每个进程独立 Runtime，共享同一 `executions.db`。
- 延迟：按进程内 `invoke` 计时；聚合时报告 p50/p95/p99 与成功/失败计数，不混算失败调用耗时为成功延迟。

## 4. 冷启动 / 热启动 / 稳态

| 状态 | 定义 | 记录方式 |
| --- | --- | --- |
| Cold | 新建进程 + 首次调用；文件系统缓存状态不可强制控制，需记录实际条件 | 单独标注，不与稳态混合 |
| Warm | 同进程内前 `w` 次不计入统计 | `w_crypto = 3`，`w_e2e = 5` |
| Steady | warm-up 后的连续调用 | 主统计口径 |

不能强制清空 OS 页缓存时，必须写明“cold”只是进程级冷启动，不是存储级冷启动。

## 5. 测量与统计规范

1. 计时源：Python `time.perf_counter_ns()`；Rust 侧使用 `std::time::Instant`；单位统一为 µs（报告保留 3 位小数）。
2. 重复次数：
   - E1（Setup/Prove/Verify）：每配置 `n ≥ 30` 次测量；Setup 因成本高可 `n = 10`，但必须单列。
   - E2/E3（单 Agent 延迟）：`n ≥ 100` 次。
   - E4（并发）：每个并发度至少 3 次独立 run，每次 run 固定 operation 数（建议 `ops_per_process = 20`）；报告 run 间波动。
3. 分位数：nearest-rank；同时报告 n、mean、SD、min、max。
4. 置信区间：对 p50/p95 用 bootstrap（10,000 次重采样）给 95% CI；run 级指标按 run 聚合后再统计。
5. 异常值：不删除离群点；若剔除，必须同时报告剔除前后结果与剔除规则。
6. 时钟/计时误差：记录 OS 计时器精度；`subprocess` 往返必须与核心验证分开报告。
7. 每次 run 必须记录开始/结束时间、Git SHA、机器负载（CPU 占用）、电源计划、是否插电、后台进程说明。

## 6. 环境记录模板（每次 run 必填）

```yaml
run_id: <UTC timestamp + short sha>
git_sha: <HEAD>
branch: <branch>
cpu: <model, physical/logical cores>
ram_gb: <>
os: <Windows build>
rustc: <version>            # rustc -V
cargo_profile: release      # [profile.release] opt-level / lto / codegen-units
python: <version>
arkworks: <version from Cargo.lock>
sqlite: <python sqlite3 version / libsqlite3 version>
power_plan: <high performance / balanced>
background_load: <none / described>
cold_or_warm: <cold / warm / steady>
n: <repetitions per configuration>
warmup: <count>
notes: <any deviation>
```

构建命令固定为：

```
cargo build --release --manifest-path experiments/p3_a_runtime_proof_admission/Cargo.toml
```

## 7. 实验矩阵

| 编号 | 目的 | 因子与水平 | 指标 | 样本量 |
| --- | --- | --- | --- | --- |
| E1 | 密码学基线 | Setup / Prove / Verify | `T_setup`、`T_prove`、`T_verify_core`、`T_verify_cli`、proof size | Setup n=10；Prove/Verify n≥30 |
| E2 | 单 Agent 端到端分解 | 一次成功调用 | `T_commit`、`T_verify_*`、`T_admission_inc/excl`、`T_reserve`、`T_handler`、`T_complete`、`T_e2e_inc` | n≥100 |
| E3 | 多次调用 | 连续 k=1,10,50 次成功调用（每 operation 唯一 proof） | 每调用 `T_e2e_inc`、`T_verify_cli`（或 `T_verify_core`）、`T_prove`（独立子序列）、累计 Prove/Verify 成本、累计吞吐、存储增长 | 每 k 组 3 runs |
| E4 | 并发 | c=1,2,4,8 独立进程；共享 DB | 吞吐、p50/p95/p99、成功/拒绝数 | 每 c 3 runs × 20 ops/process |
| E5 | 存储开销 | A0 Null Store / A1 真实 Store + Store 探针 / A2 原样 Runtime | `T_reserve_excl`、`T_complete`、A2−A0 持久化路径差值、每 operation DB 写放大 | 每臂 n≥100 |
| E6 | 瓶颈分解 | 由 E1/E2/E4 汇总 | exclusive 叶子节点占 `T_e2e_inc` 比例 + `T_glue` | 汇总 |

E3/E4 的每份请求必须使用唯一 `operation_id` 与 Nullifier（P4-B1 生成器批量产出）；预算 quota 需按测量规模配置，避免把 `BUDGET_EXCEEDED` 误计为性能失败。若需多次 run，每次使用全新数据库与适配的 proof 批次；具体批次生成方式在 P5-B 记录。

### 7.1 E3 的 Prove / Verify 补充测量

Q3 要求“多次调用时 Prove / Verify 成本如何变化”，因此 E3 必须包含两个子序列：

1. **E3-Runtime**：使用预生成 proof 执行 k 次 `invoke`，逐次记录 `T_e2e_inc`、`T_verify_cli`（若 P5-B 提供进程内入口则同时记录 `T_verify_core`）、`T_reserve_excl`，并计算累计 Verify 成本 `Σ T_verify`。
2. **E3-Prove**：在 Runtime 之外独立生成 k 份 proof（同一 Setup、同一 Proving Key），逐次记录 `T_prove`，并计算累计 Prove 成本 `Σ T_prove`。

两者必须分开报告：Runtime 不执行 Prove，不能把 Prove 成本算进 `T_e2e_inc`。报告中同时给出：

- 单次 `T_prove` 随 k 的变化（均值、p50、p95）；
- `T_verify` 随 k 的变化；
- 累计成本曲线与线性拟合斜率（µs/operation），用于判断是否存在随规模增长的额外开销（如数据库增长、WAL 增大）。

斜率解释边界：

- E3-Prove 的斜率只描述**证明生成成本**随样本数的变化，不得用于推断数据库增长、WAL 或 Store 开销。
- 数据库增长、WAL 与持久化相关结论只能来自包含真实 Store 操作的 E3-Runtime / E5 测量，并需同时报告数据库文件大小与 WAL 大小随时间的变化。

### 7.2 E5 三个对照臂的操作边界

| 臂 | Store 实现 | 明确省略/保留的操作 | 目的 |
| --- | --- | --- | --- |
| A0 | 测试用 `NullExecutionStore`（与 `P252ExecutionStore` 同接口、内存 no-op） | 省略 SQLite 连接、`BEGIN IMMEDIATE`、重放/预算查询、插入与提交；保留 Admission、Registry、Handler、参数检查 | 提供不含持久化的下界 |
| A1 | 真实 `P252ExecutionStore` 子类，在 `reserve()` / `complete()` 内外插入计时探针；每次使用全新数据库 | 与 A2 完全相同的业务操作：参数检查 → Admission（含真实验证）→ Registry 解析 → `reserve` → Handler → `complete`；仅额外增加计时探针 | 获取每次 Store 调用的独立耗时（`T_reserve` / `T_complete`），不用于单独定义“Store-only 总成本” |
| A2 | 真实 `P252ExecutionStore` + 原样 `P252ToolRuntime.invoke()` | 与 A1 相同的全部业务步骤，不在生产路径中插入探针，仅外部整体计时 | 真实端到端延迟基线 |

A1/A2 的差异仅在于**是否插入计时探针**，两者执行的业务操作相同。因此：

- 不得把 A2−A1 解释为“Store 成本”或“Runtime 胶水成本”；
- Store 相关开销只能由 A1 的 `T_reserve` / `T_complete` 探针和 A2−A0 的持久化路径总差值描述；
- 若 P5-B 的实现使 A1/A2 无法区分（例如探针开销低于计时噪声），必须在报告中如实说明，并将 A2−A0 作为唯一可报告的持久化成本上界。

一致性条件（三臂必须相同，否则不得比较）：

- 三臂都执行相同的 Admission（含 Groth16 验证）、Registry 解析、参数检查与 Handler stub；A1 不得以“只测 Store”为由跳过授权验证。
- 同一批预生成 proof（同一 VK、同一 Setup）；
- 同一 Handler stub、同一参数、同一 `AdmissionClock` 行为；
- 同一进程数、同一 n、同一 warm-up 次数、同一台机器与电源计划；
- 每个 operation 唯一，A1/A2 每次 run 使用全新临时数据库；
- A0 的 no-op Store 只省略持久化语义，不跳过任何 Admission 或 Handler 工作。

允许的偏差必须披露：A0 不包含 SQLite 文件 IO、WAL 与磁盘同步，因此 A2−A0 的差值只能表述为“持久化路径总成本”，不能全部归因于某一条 SQL 或某一种磁盘操作。

### 7.3 E6 瓶颈分解规则

E6 只做汇总，不引入新测量：

- 叶子节点与占比规则：
  - **模式 A（整体）**：`T_verify_cli` 作为一个叶子节点，不再同时加入 `T_process_start`、`T_protocol_io`、`T_verify_core`。
  - **模式 B（拆分）**：`T_process_start`、`T_protocol_io`、`T_verify_core` 作为三个互斥叶子节点，不再额外计入 `T_verify_cli`。
  - 两种模式互斥，必须全文一致；拆分时三个子阶段的计时边界不得重叠，无法保证不重叠则退回模式 A。
- 其余叶子：`T_commit`、`T_admission_excl`、`T_reserve_excl`、`T_handler`、`T_complete_excl`、`T_glue`。
- 占比 = 叶子节点 / `T_e2e_inc`；各叶子之和必须 ≈ 100%，差值全部归入 `T_glue`。
- `T_complete_excl` 必须出现在叶子集合中；若 E2E 包含 Complete 而分解缺少该叶子，视为协议偏离。

## 8. 数据与产物规范

- 原始数据：`results/p5/<run_id>/raw.csv`（逐次样本）与 `summary.json`（聚合统计）。
- 每次 run 必须附 `env.yaml` 与命令历史。
- 图表只从 `summary.json` 生成，不得手工改数。
- 报告表格必须标注 `n`、单位、profile 与是否含子进程启动。
- 历史基线单列一节，永不与新数据同表求均值。

## 9. 有效性威胁

| 威胁 | 处理 |
| --- | --- |
| Windows 子进程启动抖动 | `T_verify_cli` 与 `T_verify_core` 分开；报告进程启动单项 |
| 文件系统缓存不可控 | 冷启动单列；不声称存储级 cold |
| SQLite WAL/磁盘抖动 | E5 单独重复 3 runs；报告 min/max |
| CPU 频率/温度漂移 | 固定电源计划；每次 run 记录时长与负载；run 间比较 |
| 防病毒/索引干扰 | 启动前说明；异常 run 标记而非静默剔除 |
| 测试 Setup 非生产 | 所有性能结论限定为测试 Setup 与测试 VK |
| 历史数据不可比 | 只作量级参考，不并入统计 |

## 10. 协议冻结与偏离

- 本协议经独立审查后冻结；P5-B 执行时不得修改指标定义与统计口径。
- 新增指标或改变样本量必须在结果报告中列为“协议偏离”，并同时保留原口径结果。
- 不修改 Runtime / Store / Schema / 电路 / 既有测试；测量通过外部计时包装完成。

## 11. 停止条件

本轮只提交协议，不运行 Benchmark、不启动 P5-B、不合并、不修改 main。
