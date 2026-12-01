# P2.4.3 — Midnight Proofs 后端可行性报告

## 1. 结论

```text
BACKEND_SELECTION=FEASIBLE
BACKEND_CLASSIFICATION=Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)
```

固定后端 `midnightntwrk/midnight-zk`，上游源码提交 `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3`，crate 版本 `midnight-proofs 0.9.0-rc.2` 与 `midnight-curves 0.4.0-rc.2` 已能在当前 Rust 环境编译，并在 BLS12-381 Fr / KZG / BLAKE2b-256 transcript 下完成最小电路的真实 proof 与 verify。

该实现不是原版 Zcash Halo2，也不是未经修改的 PSE Halo2 v0.3；Midnight 官方仓库记录其最初源自 PSE Halo2 v0.3，但已演化为独立实现。本阶段始终使用 `Halo2-derived (Midnight Proofs, PSE Halo2 v0.3 lineage)` 分类。

## 2. 固定选择核验

| 项目 | 固定值 | 实测 |
|---|---|---|
| 仓库 | `midnightntwrk/midnight-zk` | git dependency pinned 到指定 rev |
| 源码提交 | `4575056ad96a2e70321f0bd8577dea2cd8d8b2e3` | Cargo.lock / git checkout 一致 |
| Proof crate | `midnight-proofs 0.9.0-rc.2` | cargo 编译通过 |
| Curves crate | `midnight-curves 0.4.0-rc.2` | cargo 编译通过 |
| 电路字段 | BLS12-381 Fr / Midnight `Fq` | 模数与冻结 Arkworks `Fr` 一致 |
| PCS | KZG | `ParamsKZG::<Bls12>::unsafe_setup` 可用 |
| Transcript | BLAKE2b-256 | `CircuitTranscript<Blake2b256>` 完成 proof/verify |

## 3. 字段桥接

冻结 O2 使用 `ark_bls12_381::Fr`；Midnight Proofs 使用 `midnight_curves::Fq`，即 BLS12-381 配对引擎的 `Engine::Fr`。两者模数相同：

```text
r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
```

桥接口径：

```text
Arkworks Fr -> BigInt<4> -> canonical 32-byte little-endian -> Midnight Fq::from_repr
Midnight Fq -> ff::PrimeField::to_repr -> canonical 32-byte little-endian -> Arkworks Fr::from_le_bytes_mod_order
```

固定测试值全部通过双向验证：

```text
0, 1, 2, 3, 5, 17, 23, 29, Fr::MODULUS - 1
```

测试同时验证：

- Nine canonical byte round-trips；
- Arkworks 模数字节与常量表一致；
- 冻结 Poseidon 的全部 ARK/MDS 参数逐项转换后数值一致；
- 手工 Midnight-field Poseidon 与冻结 Arkworks `poseidon_hash_native()` 在测试输入上一致。

## 4. 最小 Smoke Test

测试电路：`a * b = c`，其中 `a,b` 为私有 advice，`c` 通过 instance 公开。

```text
SMOKE_K=4
SMOKE_A=2
SMOKE_B=3
SMOKE_C=6
MIDNIGHT_KZG_SMOKE=PASS
MIDNIGHT_KZG_SMOKE_PROOF_BYTES=1364
MIDNIGHT_KZG_SMOKE_VK_BYTES=482
MIDNIGHT_KZG_SMOKE_PK_BYTES=3070
```

已验证：

1. `midnight-proofs` 与 `midnight-curves` 编译通过；
2. 可创建 BLS12-381 Fr 电路；
3. 可生成 KZG 参数；
4. 可生成 VK 与 PK；
5. 可生成真实 proof 并 verify 成功；
6. Arkworks `Fr` 与 Midnight `Fq` 规范字节双向转换通过；
7. 冻结 O2 Poseidon ARK/MDS 参数可逐项转换且保持数值一致。

## 5. Setup 边界

本阶段本地 SRS 使用 `ParamsKZG::<Bls12>::unsafe_setup(k, rng)`。这是后端明确标注的研究测试接口，不代表生产可信仪式，也不代表生产环境参数生成成本。正式外部 SRS 加载接口存在，但本阶段不下载数 GB ceremony 参数。

## 6. 未声称事项

本可行性报告不声称：

- 后端已经过安全审计；
- O2 关系已经实现并完成验收；
- 本地 SRS 具备生产可信性；
- 形式化 soundness、zero-knowledge 或匿名性；
- 相对 Groth16 或 PLONK 的性能优势。

仅当上述 smoke 与字段转换全部通过，才进入冻结 O2 电路实现。
