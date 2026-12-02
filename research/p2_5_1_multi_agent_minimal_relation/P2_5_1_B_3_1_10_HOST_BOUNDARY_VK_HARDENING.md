# P2_5_1_B_3_1_10_HOST_BOUNDARY_VK_HARDENING

| 项 | 内容 |
|---|---|
| 阶段 | P2.5.1-B.3.1.10 — Host Boundary & Verifier-Key Hardening |
| 基线分支 | `p2-5-1-b-3-1-9-dual-proof-verifier` |
| 基线 SHA | `767b2dff5876e65655c2ac74c0757cdb0ae8aab9` |
| 新分支 | `p2-5-1-b-3-1-10-host-boundary-vk-hardening` |
| worktree | `D:\Research\online-agent-budget-lab-p2-5-1-b-3-1-10-host-boundary-vk-hardening` |
| 新实验 crate | `experiments/p2_5_1_b3_host_boundary/` |
| 状态 | `P2_5_1_B_3_1_10 = READY_FOR_INDEPENDENT_REVIEW` |

---

## 1. 阶段目标

B.3.1.9 已在真实 Groth16 验证层面把 O2 proof 与 B.3.1.8 proof 连接起来。本阶段不改动该验证器，而是收紧它外围的两个信任边界：

1. **证明验证边界**：原始 proof 不能被同关系、同电路形状但独立 setup 的另一套 VK 验证通过；
2. **输入规范化边界**：交给现有电路的边数组确实来自符合 B.1/B.3.0.4 的唯一规范化结果，而不是调用方任意拼装的数组。

本阶段把三件事合并到一个窄范围阶段：

```text
Task A: Host Canonical Edge Normalization
Task B: Same-Shape Verifier-Key Regression
Task C: R4 historical test isolation fix
```

本阶段不提前进入预算守恒大电路，也不把宿主职责伪装成 R1CS 已证明的性质。

---

## 2. 只读门禁与改动范围

开始前只读门禁全部通过：

- 主仓库存在其他任务未跟踪目录，未清理、未移动；
- 基线提交 `767b2dff5876e65655c2ac74c0757cdb0ae8aab9` 的父提交为 `1c7edcb5ff3a05fbee1cbd0581f4fbe3047a298c`；
- 远端基线分支 `p2-5-1-b-3-1-9-dual-proof-verifier` HEAD 与指定基线 SHA 一致；
- 目标分支本地与远端均不存在；
- 目标 worktree 路径不存在；
- 既有 worktree 未被修改或清理；
- 从指定 SHA 创建独立 worktree。

白名单文件：

```text
experiments/p2_5_1_b3_host_boundary/.gitignore
experiments/p2_5_1_b3_host_boundary/Cargo.toml
experiments/p2_5_1_b3_host_boundary/Cargo.lock
experiments/p2_5_1_b3_host_boundary/src/lib.rs
experiments/p2_5_1_b3_host_boundary/tests/canonical_edge_normalization.rs
experiments/p2_5_1_b3_host_boundary/tests/same_shape_vk_binding.rs

experiments/p2_5_1_b3_groth16_spike/tests/edge_membership.rs

research/p2_5_1_multi_agent_minimal_relation/P2_5_1_B_3_1_10_HOST_BOUNDARY_VK_HARDENING.md
```

未修改：

```text
native.rs
circuit.rs
O2 电路、witness、五公开输入和 O2VerifierConfig
B.3.1.1–B.3.1.9 冻结实现
B.3.1.9 DualProofVerifier 实现
B.1 / B.2 / B.3.0 设计基线
PLONK、Halo2 及其他证明系统实验
在线预算系统、Journal、Executor、Receipt 实现
```

依赖仅通过 path dependency 复用现有 crate，Arkworks 保持 `0.5.0`，BLS12-381 `Fr`。

---

## 3. Task A — Host Canonical Edge Normalization

### 3.1 责任边界

冻结 `native.rs` 已明确说明：`EdgeSet::poseidon_inputs()` 假设调用方提供了 B.1-canonical Fr 数组，它本身不负责 UTF-8 排序或重复 ID 检查。根目录 `canonical.py` 处理 canonical JSON 与签名辅助，也不是边数组规范化模块。

本阶段新增独立模块，不修改 `native.rs`。职责划分如下：

```text
Host normalization module:
    原始 UTF-8 排序
    重复 raw ID 检查
    ID → Fr 碰撞检查
    每条边的字段语义检查

Frozen native reference:
    B.1 hash_to_fr(DOMAIN_ID, edge_id)
    B.1 frozen Poseidon edge_set_commit

Groth16 circuit:
    对输入承诺、字段和成员关系做 R1CS 约束
    不证明宿主排序或 ID 碰撞检查
```

### 3.2 公开接口

```rust
pub struct CanonicalEdgeSet { /* canonical EdgeSet + its commitment */ }

pub fn normalize_edge_set(
    parent_id: &str,
    edges: Vec<Edge>,
) -> Result<CanonicalEdgeSet, NormalizeError>;

impl CanonicalEdgeSet {
    pub fn edge_set(&self) -> &EdgeSet;
    pub fn edge_set_commit(&self) -> Fr;
}
```

`CanonicalEdgeSet` 在一次调用中生成唯一规范数组与该数组的 `edge_set_commit`。调用方通过 `edge_set()` 取得同一份数组并交给 `O2RequestBoundMembershipCircuit` 等证明接口，不接受分别提供的“承诺数组”和“证明数组”。

公开 mapper 固定为：

```text
hash_to_fr(DOMAIN_ID, edge_id)
```

生产调用方不能选择映射算法。

### 3.3 规范化流程

严格按任务包顺序执行：

```text
原始 EdgeSet
    ↓
按 edge_id 原始 UTF-8 字节升序排序
    ↓
检查重复 raw edge_id
    ↓
hash_to_fr(DOMAIN_ID, edge_id)
    ↓
检查映射后的 edge_id_Fr 两两不同
    ↓
验证每条真实 Edge 的 B.1 字段语义
    ↓
生成唯一 CanonicalEdgeSet
    ↓
用冻结 native Poseidon 计算 edge_set_commit
```

说明：

- 排序使用 `edge_id.as_bytes()` 的字节序；
- 不做 Unicode normalization、不做大小写折叠、不做 trim；
- 重复 raw ID 与 Fr 映射碰撞分别返回不同错误；
- Fr 碰撞检查覆盖同一个父账户的完整边数组，不只看选中路径边；
- 未新增 `child_id` 全局唯一性、最大边数或 ID 字符串规范化规则；
- `MAX_CHILD_EDGES` 等协议级上限仍留待后续冻结。

### 3.4 错误类型

```rust
pub enum NormalizeError {
    DuplicateRawEdgeId,
    EdgeIdFrCollision,
    InvalidEdgeStatus,
    ClosedPresentMismatch,
    NonZeroClosedVersionWhenAbsent,
    ClosedVersionMismatch,
}
```

字段语义：

```text
status ∈ {1,2,3,4,5,6}

closed_present = 1  ⇔  status = CLOSED_RECLAIMED
closed_present = 0  ⇒  closed_version = 0
closed_present = 1  ⇒  closed_version = version
```

非法字段不会被静默纠正。例如 `closed_present=false` 但 `closed_version=123` 会被拒绝。

### 3.5 人工注入 Fr 碰撞测试

真实 SHA-256-to-Fr 碰撞不可用，也不应依赖寻找真实碰撞。实现中保留私有辅助函数：

```rust
normalize_edge_set_with_mapper(parent_id, edges, mapper)
```

公开入口固定调用 B.1 `hash_to_fr`。单元测试通过私有 mapper 让两个不同 raw ID 映射到相同 Fr，验证 `EDGE_ID_FR_COLLISION` 拒绝逻辑有效。该测试只证明宿主检查逻辑有效，不表示发现了真实 SHA 碰撞。

---

## 4. Task B — Same-Shape Verifier-Key Regression

B.3.1.9 的 `src/lib.rs` 未修改。新增独立测试文件，分别构造：

```text
原始 O2 VK + 有效 O2 proof
原始 B.3.1.8 VK + 有效 B.3.1.8 proof
同关系同形状但独立 setup 的备用 O2 VK
同关系同形状但独立 setup 的备用 B.3.1.8 VK
```

备用 O2 VK 仍来自 `IdentityDirectCircuit` 同一关系与相同公开输入结构；备用 B.3.1.8 VK 仍来自 `O2RequestBoundMembershipCircuit<2, 1>`。两者都使用不同的可复现测试随机种子。测试通过压缩序列化字节比较确认备用 VK 与原始 VK 不同。

`OnceLock` 复用 fixture，避免每项测试重复生成 setup。

| 测试 | 验证器构造 | 预期 |
|---|---|---|
| `alternate_o2_vk_with_same_relation_shape_is_rejected` | `DualProofVerifier::new(alternate_o2_vk, original_b318_vk)` | `InvalidO2Proof` |
| `alternate_b318_vk_with_same_relation_shape_is_rejected` | `DualProofVerifier::new(original_o2_vk, alternate_b318_vk)` | `InvalidB318Proof` |

两项测试在应用错误 VK 前，都先确认原始 proof 在原始 VK 下验证成功。固定种子仅作可复现测试材料，不是生产密钥。

---

## 5. Task C — R4 历史测试隔离性修复

仅修改：

```text
experiments/p2_5_1_b3_groth16_spike/tests/edge_membership.rs
membership_rejects_unselected_edge_with_illegal_status()
```

修改前，未选中边同时设置：

```text
status = 7
closed_present = true
closed_version = version
```

这同时违反状态枚举和 closed 字段关系，可能掩盖枚举约束被误删的回归。修改后：

```text
status = 7
closed_present = false
closed_version = 0
```

保留原来的重新计算 commitment 与 `is_satisfied() == false` 断言。该测试现在只针对非法 `status`。其他 R4 测试继续覆盖 closed 字段双向绑定。未修改同文件 circuit 实现、其他测试或研究结论，也未重开 R1–R4 历史提交。

---

## 6. 测试覆盖与门禁

新 crate 全部测试：

```text
src/lib.rs 单元测试                         2 passed
tests/canonical_edge_normalization.rs      11 passed
tests/same_shape_vk_binding.rs              2 passed
合计                                        15 passed / 0 failed
```

`canonical_edge_normalization.rs` 覆盖：

- 无序输入按 UTF-8 字节排序；
- 不同排列得到相同规范数组与承诺；
- 重复 raw edge ID 拒绝；
- 状态 1–6 全部接受；
- 状态 0、7 拒绝；
- `CLOSED_RECLAIMED` 缺少 `closed_present` 拒绝；
- `CLOSED_RECLAIMED` 的 `closed_version != version` 拒绝；
- 非 `CLOSED_RECLAIMED` 携带 closed 字段拒绝；
- `closed_present=false` 但 `closed_version` 非零拒绝；
- B.1 TV1 产生冻结承诺；
- 同一 `CanonicalEdgeSet` 进入 B.3.1.8 R1CS 正向测试。

执行门禁：

```text
cargo fmt --manifest-path experiments/p2_5_1_b3_host_boundary/Cargo.toml -- --check
    OK

cargo test --offline --manifest-path experiments/p2_5_1_b3_host_boundary/Cargo.toml
    15 passed / 0 failed

cargo test --offline --manifest-path experiments/p2_5_1_b3_groth16_spike/Cargo.toml
    129 passed / 0 failed

cargo test --offline --manifest-path experiments/p2_5_1_b3_cross_proof_verifier/Cargo.toml
    10 passed / 0 failed

cargo test --offline --manifest-path experiments/agent_iam_zkp_ac1_perf/Cargo.toml
    3 passed / 0 failed

cargo test --offline --manifest-path experiments/agent_iam_zkp_ac1/Cargo.toml
    5 passed / 0 failed

git diff --check
    OK
```

行尾说明：Windows 环境 `core.autocrlf=true` 会把冻结 `circuit.rs` 的 LF 工作副本 checkout 为 CRLF，导致 B.3.1.7 源码结构断言失败。测试前先确认 Git blob 为 LF、工作副本为 CRLF，再临时恢复工作副本为 LF；测试后恢复 checkout 行尾。没有修改测试断言，也没有提交仅由行尾转换造成的冻结文件变化。

---

## 7. 允许的结论与禁止声称

| 内容 | 本阶段允许的结论 |
|---|---|
| Edge 排序与重复检查 | 宿主规范化模块已实现并通过测试 |
| Fr 映射碰撞 | 人工注入碰撞测试证明拒绝逻辑有效；不是已找到真实 SHA 碰撞 |
| EdgeSet commitment | 复用冻结 B.1 native Poseidon 计算 |
| 电路输入 | 可从同一个只读 `CanonicalEdgeSet` 交付给现有电路 |
| VK 绑定 | 同形状独立 setup 的备用 VK 无法验证原 proof |
| R4 测试修改 | 纯测试隔离性改善，不改变电路语义 |

本阶段不声称：

```text
Groth16 电路证明了原始 UTF-8 排序
Groth16 电路证明了 edge_id_Fr 两两不同
已实现完整 Allocation Ledger
已实现预算守恒证明
已实现递归 SNARK 或 proof aggregation
已证明 Agent 身份匿名或不可关联
已形成生产级 VK 信任根与密钥分发
```

宿主规范化是输入准备路径的责任；R1CS 约束只对其接收到的承诺、字段和成员关系负责。本阶段把两者边界写清楚，但没有把宿主检查“上移”成电路性质。

---

## 8. 最终状态

```text
P2_5_1_B_3_1_10 = READY_FOR_INDEPENDENT_REVIEW
```

完成后停止，等待独立审查；不进入 B.3.1.11。
