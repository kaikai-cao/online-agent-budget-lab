# P2.4.3 — Halo2 Backend Classification

## 1. 固定分类

```text
proof_system=Halo2-derived (Midnight Proofs)
backend_label=Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)
upstream_repository=midnightntwrk/midnight-zk
upstream_commit=4575056ad96a2e70321f0bd8577dea2cd8d8b2e3
proof_crate=midnight-proofs 0.9.0-rc.2
curves_crate=midnight-curves 0.4.0-rc.2
field=BLS12-381 Fr exposed by midnight-curves as Fq
pcs=KZG over BLS12-381
transcript=BLAKE2b-256
```

不得写成：

```text
Zcash Halo2
unmodified PSE Halo2 v0.3
vanilla Halo2
```

## 2. 技术沿革

Midnight 官方仓库在 `4575056a` 的 README 中明确记录：

- `proofs` 最初是 PSE Halo2 v0.3.0 的 fork；
- PSE Halo2 v0.3.0 本身源自 Zcash Sapling proving system；
- 后续 codebase 已与上游 divergent，不再是 maintained fork，而是为 Midnight 需求定制的独立实现。

因此本阶段的准确术语是 Halo2-derived，而不是未经修改的上游 Halo2。

## 3. 与本阶段关系

本阶段使用 Midnight Proofs 的 Halo2-derived API 表达冻结 O2 关系：

- 使用 advice / fixed / instance / selector / copy-constraint 机制；
- 使用 BLS12-381 Fr（Midnight `Fq`）；
- 使用 KZG 与本地 `unsafe_setup` SRS；
- 使用 `CircuitTranscript<Blake2b256>`；
- 不修改字段、哈希、输入输出、witness 或 Policy v1。

## 4. 与其他证明系统条目的界线

| 条目 | 分类 |
|---|---|
| Groth16 O2 | Arkworks Groth16 / R1CS / circuit-specific setup |
| Vanilla PLONK O2 | catmcgee/rust-plonk / vanilla gate / KZG |
| Halo2-derived O2 | Midnight Proofs / PSE Halo2 v0.3 lineage / KZG |

三者必须在论文与报告中分别记录 Setup、PCS、电路表达结构与成本，不得把 Halo2-derived 的 rows/domain size 与 PLONK gate count 或 Groth16 R1CS constraints 直接当作同一维度比较。
