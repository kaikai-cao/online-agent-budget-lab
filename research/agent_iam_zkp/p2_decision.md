# P2.0 — Agent-IAM ZKP 问题定义与阶段决策

## 1. 决策

```text
P2.0_DECISION       = GO
GO_SCOPE            = 仅进入 P2.1 最小可运行 ZKP 原型
PAPER_GO            = NO
PRODUCTION_GO       = NO
SECURITY_CLAIM_GO   = NO
NOVELTY_CLAIM       = NARROW_SYSTEM_COMPOSITION_ONLY
```

`GO` 的含义不是“研究问题已解决”，而是：

> 问题可被收缩成一个精确、可证伪、可最小实现的 ZK relation；相关工作没有关闭该关系；值得用 P2.1 原型验证可行性。

若把问题理解为“ZKP 已经证明能让审计者在隐私条件下验证 Agent-IAM 操作实例授权并保持恢复链”，则答案是 **HOLD**：P2.0 只完成了问题定义和关系规格，没有实现、没有测试、没有证明。

---

## 2. 对用户研究问题的直接回答

用户问题：

> ZKP 能否让独立审计者验证 Agent 的某次具体权限变更获得了正确授权，同时减少其对敏感身份和策略信息的依赖，而且不破坏操作实例级审计与恢复？

P2.0 的回答是：

1. **理论上存在明确路径**：把凭证有效性、策略满足、范围覆盖、请求摘要、审批实例和 nullifier 放进同一个 ZK relation，并把 Provider 执行证据保留在独立关系中。
2. **现有工作覆盖了部分构件**：属性隐藏、策略隐藏、选择性披露、匿名问责、委员会签名验证外置等均有先例。
3. **现有工作没有覆盖完整组合**：尤其是“审批 nonce/request_ref → 具体 IAM mutation digest → nullifier → Provider event → Journal/Receipt recovery”的实例级闭合。
4. **是否已经可行仍未证实**：成本、电路内签名、撤销状态、Provider 句柄扩展都未验证。
5. **结论**：`GO_TO_P2.1`，目标是用最小原型证伪或支持该路径，而不是进入论文正文。

---

## 3. 相关工作结论

### 3.1 五篇核心工作的证据等级

| 工作 | 证据等级 | 已确认能力 | 本问题缺口 |
|---|---:|---|---|
| JNCA 2023 | 全文 | 私有属性谓词、hash metadata 主体链接、原子 zkVerifier | 无审批实例、无 IAM operation digest、无 Provider 证据 |
| ePrint 2026/1003 | 摘要+代码 | 属性/策略双向承诺隐藏，内积关系 | 代码证明为模拟；statement 只绑定 data/requester/commitments |
| W3C BBS | 规范全文 | 选择性披露、不可链接派生证明、holder binding/pseudonym | 无任意策略满足证明、无操作实例/恢复绑定 |
| JISA 2024 InvisiReveal | 摘要级 | 匿名访问、属性承诺、BC-VC 问责 | 问责目标是恶意请求者身份，不是审批—执行实例 |
| IEEE 2025 | 全文 | SSI+ABAC+ZKP、commit-and-prove、多谓词、成本数据 | nonce 是 holder challenge；无审批消费/执行证据/恢复链 |

完整矩阵见 `related_work_matrix.md`。

### 3.2 相关工作排除的宽泛声明

以下主张在 P2.0 后被明确排除：

- “首次把 ZKP 用于 IAM/访问控制”；
- “首次隐藏属性或策略”；
- “首次做选择性披露/匿名凭证”；
- “首次做匿名问责”；
- “首次用 nullifier 防重放”。

剩余可研究的是**狭窄但非空的组合关系**：多个已有构件能否在“高影响 IAM 变更 + 操作实例审计 + 恢复”这一具体场景中同时成立，并且以精确公开/私有边界描述。

---

## 4. 四类基线比较

| 方案 | 实例绑定 | 隐私保护 | 策略满足证明 | 防重放 | 成本 | 判断 |
|---|---|---|---|---|---|---|
| 普通数字签名授权 | 强；直接签 request_ref/digest/nonce | 弱；审计者需看身份和策略上下文 | 否，只验签 | 需外部账本 | 最低 | 必须保留的强基线 |
| 哈希承诺 + 签名 | 中；承诺可绑定字段 | 打开前隐藏，打开后暴露 | 否；承诺本身不证明谓词 | 需外部账本 | 低 | 不能单独满足本问题 |
| BBS 选择性披露 | 弱到中；需额外上下文绑定 | 强；隐藏未披露字段，派生证明不可链接 | 否；不证明任意策略谓词 | 需 presentation/context 机制 | 中 | 适合作为凭证层基线 |
| 通用 ZKP + nullifier | 强；`h_req`/`id_op`/`h_bind`/`nul` 同时绑定 | 强；可隐藏属性、策略、签发者选择 | 是 | nullifier 账本 | 高 | 本阶段唯一候选路线 |

结论：

- 若目标是“最低成本、审计者可信且不需要隐私”，普通签名足够；
- 若目标是“只隐藏少量字段”，BBS 可能足够；
- 若目标是“隐藏属性与策略，同时证明策略满足和具体操作实例绑定”，通用 ZKP 是必要候选；
- ZKP 的增益不是“可验证授权”本身，而是**在减少泄露的同时保持可验证性**。

---

## 5. ZKP 多提供什么

在 `relation_spec.md` 的关系下，ZKP 相对普通签名/承诺/BBS 增加的是：

1. **凭证有效性隐私化**：审计者不必看到具体 issuer/approver 身份和完整凭证内容，只需信任公开 key root。
2. **策略满足隐私化**：证明策略谓词成立，而不公开阈值、集合或完整策略参数。
3. **范围覆盖隐私化**：证明本次 operation、target、scope 被凭证权限覆盖，而不公开成员、组、endpoint 细节。
4. **请求实例绑定**：`h_req`、`id_op`、`h_bind` 覆盖 `request_ref`、nonce、ETag、operation、member/group。
5. **隐私保护的防重放**：`nul_appr` 由凭证绑定秘密与审批 nonce 派生；账本只看到 nullifier。
6. **授权/执行分离**：`π_auth` 只证明授权，`R_exec_link` 独立证明 Provider 事件与 Journal/Receipt 的实例归属。
7. **恢复兼容**：公开句柄可把 proof 与已有 RESULT/Receipt 证据关联，避免牺牲 E.1.1.1 的交叉绑定成果。

这些增益是**设计层增益**，尚未经 P2.1 实现验证。

---

## 6. ZKP 增加的成本与风险

### 6.1 计算与存储

- 电路内签名验证成本高；
- Merkle 路径、策略谓词、哈希规范化和 nullifier PRF 都增加约束；
- membership/范围谓词可能显著放大电路；
- 若使用 trusted setup，需要处理 proving key、verification key、toxic waste 与版本管理；
- 公钥/状态根/nullifier 账本需要额外基础设施。

### 6.2 密钥管理

- issuer key、approver key、provider key 的轮换策略；
- `sk_null` 丢失或泄露的处理；
- key root 版本与旧 proof 的兼容；
- 电路 VK 与策略版本绑定。

### 6.3 隐私风险

- 公开 `h_req`、`id_op`、`h_bind`、`nul_appr` 仍可链接同一实例；
- 固定 `tag_ctx` 会跨审计域链接；
- 时间粒度和链上交易元数据不在 ZK 保护范围；
- 策略结果和小集合谓词仍可能泄露属性信息；
- 把 issuer 签名验证移出电路可能引入链上验签链接性。

### 6.4 语义风险

- 授权证明被误读为执行证明；
- Provider 签名事件被误读为真实状态变更；
- `NO_CHANGE / CONFLICT / REJECTED` 被误记为已执行；
- nullifier 可任意选择时，防重放失效；
- 审批撤销与消费竞态若未线性化，仍存在 TOCTOU。

---

## 7. 为什么不是 HOLD 或 NO-GO

### 不是 NO-GO

- 至少存在一个精确到输入输出的 relation；
- 相关工作没有覆盖完整组合；
- 现有工程原型提供了 Provider evidence binding、Receipt/Journal cross-binding、Hybrid 执行边界，可作为 P2.1 对照与接口基础；
- 最小原型可证伪，不需要先解决通用策略编译或生产部署。

### 不是完全 GO

- 没有运行原型；
- 没有电路、证明系统和成本数据；
- 没有实现 nullifier 账本语义；
- 没有处理 Provider event 中私有句柄扩展；
- 没有形式化安全证明；
- 论文贡献仍可能被评为“组合式系统工程”而非新方法。

因此采用：

```text
GO = GO_TO_P2.1_ONLY
```

---

## 8. P2.1 最小原型范围

建议 P2.1 只做以下内容：

### 8.1 必须实现

1. `R_auth` 的可执行版本，公开输入严格按 `relation_spec.md`；
2. `R_exec_link` 或等价的非 ZK 验证桥；
3. 一个 issuer、一个 approver、一个策略谓词、一个 nullifier 域；
4. 两种操作：`AddMember`、`RemoveMember`；
5. 两份内容相同但 `approval_nonce` / `request_ref` 不同的审批；
6. 正例：授权证明通过、Provider 证据通过、Receipt/Journal 交叉绑定通过；
7. 负例 N1–N12；
8. 公开输入泄露清单；
9. 证明/验证/见证生成成本记录；
10. 明确写出未声称的性质。

### 8.2 明确不做

- 不修改生产 `src/online_budget`；
- 不重跑 E1–E3；
- 不实现通用策略编译器；
- 不做链上部署；
- 不做性能比较主张；
- 不把 toy signature/hash 结果外推到生产 Ed25519/SHA-256；
- 不声称 soundness、ZK、匿名性或生产安全。

### 8.3 技术选择建议

P2.1 可以优先选择便于电路实现的签名/哈希，但要显式标注为原型实例化。若采用 commit-and-prove 把 issuer authenticity 移到电路外，必须记录：

- 哪一部分检查离开了电路；
- 验证者额外信任什么；
- 是否引入链上验签可链接性；
- 该变体与完整 `R_auth` 的差距。

---

## 9. P2.1 验收门槛

P2.1 只有在以下条件全部满足时才可建议进入 P2.2：

| 门槛 | 要求 |
|---|---|
| 关系实现 | 公开输入、私有见证、检查项与 P2.0 规格逐项对应 |
| 实例绑定 | 不同 nonce/request_ref 的审批不可互换 |
| 请求绑定 | ETag/request_ref/operation/member/group 变化均导致验证失败 |
| 重放 | 同一 nullifier 第二次被拒 |
| 执行分离 | 有效 `π_auth` 不能替代 Provider 证据；错误 event 被拒 |
| 恢复兼容 | Receipt、Journal RESULT、ProviderEvent 的同实例检查通过 |
| 隐私口径 | 公开输入清单与实际 transcript 一致 |
| 成本口径 | 只报告实测结构/时间；不跨不同系统不公平比较 |
| 文档边界 | 明确写 `PAPER_GO=NO`，除非用户另行授权论文阶段 |

任一核心门槛失败，应降级为 `HOLD`，不得通过改名或改口径制造 GO。

---

## 10. 最终交付判断

本阶段完成：

- 五篇核心工作证据分级；
- 四类基线比较；
- 威胁模型与信任边界；
- `R_auth` 与 `R_exec_link` 的精确输入输出规格；
- 公开泄露函数；
- 12 条 P2.1 负例；
- 窄范围 GO 决策和 P2.1 验收门槛。

本阶段没有完成：

- 任何实现；
- 任何真实证明；
- 任何安全性质证明；
- 论文正文；
- 生产集成。

**最终状态**：

```text
P2.0 = GO（仅限进入 P2.1 最小可运行 ZKP 原型）
下一步 = P2.1，而不是继续无限期文献调研
```
