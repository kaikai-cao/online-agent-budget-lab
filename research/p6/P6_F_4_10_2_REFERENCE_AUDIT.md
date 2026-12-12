# P6-F-4-10-2 参考文献核验与补全：审查报告

基线：`5e26188783ffe79c41e1c0ce1255b7445c249a6c`。本阶段只做文献证据核验、引用标记与事实精度修订，不改动实验数据、攻击统计、公式、表格与结论。

## 1. 核验方法与证据等级

- 每个条目至少回源一个权威页面：出版商正式页面、会议论文集、RFC Editor、arXiv 摘要页、或仓库中的依赖锁定文件。
- 元数据以页面原文为准；检索摘要只用于定向，不作为唯一依据。
- 未能回源的元数据不进入文献表；能回源但本轮未逐页打开全文的，标注 `PARTIALLY_VERIFIED` 并说明缺项。
- 正文中的外部实验数字，只有能定位到公开材料时才保留，否则删除或改写为可支撑的定性表述。

## 2. 原有 [1]–[15] 逐条结果

| 编号 | 条目 | 状态 | 回源证据 | 处理 |
| --- | --- | --- | --- | --- |
| [1] | zk-creds | VERIFIED | IEEE S&P 2023 论文页与 PDF；作者 Rosenberg, White, Garman, Miers；DOI 10.1109/SP46215.2023.10179430 | 保留，未给页码（本轮未见正式页码） |
| [2] | zkLedger | VERIFIED | USENIX NSDI 2018 论文 PDF；作者 Narula, Vasquez, Virza；页码 65–80 | 保留 |
| [3] | Prezta | VERIFIED | USENIX Security 26 正式论文页与论文集：pp. 5811–5830；作者 Wei, Ameer, Zhang, Borisov；arXiv:2607.11466 为预印本 | 条目改为正式会议论文并补页码；四个数字删除 |
| [4] | Macaroons | VERIFIED | NDSS 2014 议程页与论文 PDF | 保留 |
| [5] | SPKI/SDSI | VERIFIED | RFC Editor / IETF 检索页：RFC 2693，1999-09，Experimental，六位作者 | 保留 |
| [6] | 可委托匿名凭证 | VERIFIED | Springer CRYPTO 2009 目录：Belenkiy 等六人，pp. 108–125 | 保留；未给分章 DOI（章号未能确认） |
| [7] | OAuth Token Exchange | VERIFIED | RFC Editor：RFC 8693，2020-01，Proposed Standard，五位作者 | 保留 |
| [8] | 对象能力 | VERIFIED | JHU 机构库（JScholarship）所存 2006 年博士论文：作者、标题、学位与年份一致 | 保留 |
| [9] | AgentDojo | VERIFIED | arXiv:2406.13352 摘要（97 任务、629 安全用例）；NeurIPS 2024 Datasets & Benchmarks 论文 PDF | 保留，数字保留 |
| [10] | CaMeL | VERIFIED | arXiv:2503.18813 摘要原文：77% 有可证安全，未防护为 84% | 保留，数字保留 |
| [11] | Authenticated Delegation | VERIFIED | arXiv:2501.09674 摘要页（八位作者） | 保留 |
| [12] | Agentic JWT | VERIFIED（类型为草案） | IETF Datatracker 存档 draft-goswami-agentic-jwt-01（2026-07，个人 Internet-Draft，Work in Progress，无标准地位） | 类型标识改为 `[EB/OL]` 并注明 Internet-Draft；正文已表述为"尚未发表性能与安全评估" |
| [13] | zkLLM | VERIFIED | ACM DL 论文页；作者 Sun, Li, Zhang；DOI 10.1145/3658644.3670334 | 保留；数值表述改为定性 |
| [14] | zkAgent | VERIFIED | ACM DL：CCS 2026，DOI 10.1145/3830454.3846564；作者 Wang, Lou, Li, Yu, Hu | 保留；表格"仅核查到摘要"改为"机制可定位（仅据公开摘要）" |
| [15] | VET | VERIFIED | arXiv:2512.15892 摘要页（Grigor, Schroeder de Witt, Birnbach, Martinovic）；AsiaCCS 2026，DOI 10.1145/3779208.3786259 | 保留 |

统计：条目 23 条全部 VERIFIED，其中 [12] 为 Internet-Draft（类型已按草案标注），[17][18][19] 为软件条目；REJECTED 0 条，条目级 UNVERIFIED 0 条。

## 3. 五组重点数字的核查结论

| 数字 | 出处 | 结论 | 处理 |
| --- | --- | --- | --- |
| 389 个策略一致性用例 / 323 通过 | [3] Prezta | UNVERIFIED：公开摘要只给出"正确实现 XACML 3.0 一致性套件的 83%"，未给出用例总数与通过数 | 删除，改为摘要可直接支撑的 83% |
| 238–250 KB 证明体积 | [3] Prezta | UNVERIFIED：摘要未涉及证明体积 | 删除 |
| 14–15.5 ms 验证耗时 | [3] Prezta | UNVERIFIED：摘要只写"数十毫秒量级"（tens of milliseconds） | 改为"验证只需数十毫秒" |
| 97 个任务 / 629 个安全测试用例 | [9] AgentDojo | VERIFIED：摘要原文逐字给出 | 保留 |
| 84% / 77% 任务完成率 | [10] CaMeL | VERIFIED：摘要原文给出 77%（可证安全）与 84%（未防护） | 保留 |

说明：83% × 389 ≈ 323 在算术上自洽，但自洽不等于有据。按本阶段规则，未定位到原始表格的数字不得保留，因此三个数字一并删除，替换为摘要原文支持的表述。

## 4. 新增技术基础条目 [16]–[22]

| 编号 | 主题 | 状态 | 证据 |
| --- | --- | --- | --- |
| [16] | 格罗特16 原始论文 | VERIFIED | EUROCRYPT 2016，Groth，LNCS 9666，pp. 305–326，DOI 10.1007/978-3-662-49896-5_11（多源一致） |
| [17] | 格罗特16 实现（arkworks ark-groth16 0.5.0） | VERIFIED | 仓库 `experiments/p6_e1_o2_fairness/Cargo.toml` 固定 `ark-groth16 = "0.5.0"` |
| [18] | Halo2 派生实现（midnight-proofs） | VERIFIED | 同一 `Cargo.toml`：`midnight-proofs` 与 `midnight-curves` 来自 `github.com/midnightntwrk/midnight-zk`，rev `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` |
| [19] | Halo2 上游谱系（PSE halo2 v0.3.0） | VERIFIED | `midnight-proofs` 的官方说明：该实现最初是 PSE 团队维护的 halo2 v0.3.0 的分支，而 PSE 版本本身源自 Zcash 的 Sapling 证明系统 |
| [20] | Ed25519 规范 | VERIFIED | RFC Editor：RFC 8032，2017-01，Informational，IRTF 流，Josefsson 与 Liusvaara |
| [21] | 样本分位数定义 | VERIFIED | The American Statistician 50(4): 361–365，1996，DOI 10.1080/00031305.1996.10473566 |
| [22] | 自助重采样基础 | VERIFIED | The Annals of Statistics 7(1): 1–26，1979，DOI 10.1214/aos/1176344552，出版记录核对一致 |
| [23] | Bootstrap 置信区间构造方法 | VERIFIED | Project Euclid：DiCiccio T J, Efron B. Statistical Science, 1996, 11(3): 189–228，DOI 10.1214/ss/1032280214 |

**为何新增 [23]**：第 6 章写的不是"使用了自助法"，而是"置信区间采用一万次重采样的百分位法"。前者只需 [22]（方法基础），后者还需要支持"如何由重采样构造置信区间"的文献，因此把 [22]（自助法原始文献）与 [23]（Bootstrap 置信区间综述）分开引用，避免用一个条目同时承担两个不同的引用命题。

**Halo2 归属的核查结论**：比较实验锁定的是 Midnight 的 `midnight-proofs` 与 `midnight-curves`（rev `4575056`），不是上游 `halo2_proofs`。据 `midnight-proofs` 的官方说明，该实现"最初是 PSE（Privacy Scaling Explorations）团队维护的 halo2 v0.3.0 的分支"，而 PSE 版本本身又源自 Zcash 的 Sapling 证明系统；此后它已分化为面向 Midnight 的独立实现。因此文献 [19] 指向 PSE 的 halo2 v0.3.0，正文表述为"最初派生自 PSE 的 Halo2 v0.3.0，现已分化为独立实现"，不写成"当前仍直接 fork 上游 Halo2"。

另需注意：另有一批实验（`d11_2_halo2_quota` 等）直接使用 `halo2_proofs = "=0.4.0"`，与本阶段比较实验不是同一依赖，不能混用为同一后端的证据。

## 5. 正文引用位置与新增标记

| 编号 | 引用位置 | 支撑的主张 |
| --- | --- | --- |
| [16] [17] | 第 4 章 §4.1，"验证方对每份证明独立检查"处 | 验证等式的构造与实现来源 |
| [18] [19] | 第 6 章 §6.4 局限第一条 | Halo2 侧为 Midnight 谱系实现，上游库仅作谱系 |
| [20] | 第 5 章 §5.3.1 验证顺序 | 清单签名算法为 Ed25519 |
| [21] | 第 6 章 §6.1.2 | 分位数采用最近秩定义 |
| [22] [23] | 第 6 章 §6.1.2 | 置信区间由一万次重采样按百分位法构造（基础方法 + 区间构造方法） |

## 6. 双向一致性检查

脚本对六章正文与 `references.md` 做双向比对：

- 正文引用编号集合：1–23；
- 文献表条目：1–23，共 23 条；
- 孤立条目（表中有、正文无）：无；
- 未定义编号（正文有、表中无）：无（扫描出现的 `[0]` 来自 0 基公开输入下标如 `x_S[0]`，非引用）。

## 7. 未解决问题与建议

1. [8]、[22]、[23] 的原始来源已在 R1 中补齐（JHU 机构库、Annals of Statistics 与 Project Euclid 记录），不再保留未核验标记；[19] 的版本依据是 `midnight-proofs` 对其来源的自述，若取得 PSE 仓库的发布标签页，可再补一次版本核对。
2. [12] 是个人 Internet-Draft，无标准地位：若投稿时版本号更新，应同步改为对应版本号；不得写成"标准"。
3. [3] 已按 USENIX Security 26 论文集补页码（5811–5830），arXiv 版本降为辅助链接。
4. [14] [15] 只依据公开摘要定位机制，正文已明确"仅据公开摘要"，不得据其摘要推测实验细节。
5. 第 2 章中"可验证执行"一行的"机制可定位（仅据公开摘要）"是基于摘要的判断，若后续获得全文应复核。
6. 文献 [17] [18] 为软件条目：按写作规范与论文、标准分开著录，正文中不得把它们表述为同行评审成果。
