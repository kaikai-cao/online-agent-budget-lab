# P2.0 — Agent-IAM ZKP 相关工作矩阵

## 0. 结论先行

本阶段**不声称**“ZKP 首次用于访问控制 / IAM / 属性隐私”。这一方向已有大量成熟工作。本文只审查一个更窄的问题：

> 能否让独立审计者验证 Agent 的某一次具体 IAM 变更获得了正确授权，同时减少其对敏感身份和策略信息的依赖，并且不破坏操作实例级审计与恢复？

五篇核心工作覆盖了属性隐藏、隐藏策略、选择性披露、匿名问责和链上许可，但没有任何一篇把以下四类证据同时放进一个可验证关系中：

1. 凭证/属性或策略满足关系；
2. 审批实例（`approval_nonce`、`request_ref`）与具体操作摘要的绑定；
3. 防重放 nullifier 或消费账本；
4. 与 Provider 签名事件、Journal RESULT、Receipt 的恢复链分离但可关联。

因此，本阶段保留的是**窄范围系统组合与关系定义**的研究空间，不是新的密码学原语声明。

---

## 1. 证据分级与材料来源

| 等级 | 含义 | 本阶段使用方式 |
|---|---|---|
| **F** | 全文或完整规范已取得并逐节审查 | 可引用算法、字段、实验表和明确限制 |
| **A+C** | 摘要 / 出版商索引片段 + 作者公开代码 | 可引用摘要级主张和代码可验证事实；不冒充论文全文 |
| **A** | 仅摘要或出版商索引片段 | 只作为摘要级证据，不据此推断协议细节 |
| **N** | 未取得 | 不引用 |

本阶段实际材料：

| 工作 | 证据等级 | 本地材料 |
|---|---:|---|
| JNCA 2023 Di Francesco Maesa et al. | **F** | `D:\Research\p2-zkp-literature-tmp\jnca2023-jina.md` |
| IEEE 2025 Piper, Wolf, Heiss | **F** | `D:\Research\p2-zkp-literature-tmp\arxiv2510-05807.md` |
| W3C VC-DI BBS Cryptosuites v1.0 | **F** | `D:\Research\p2-zkp-literature-tmp\w3c-bbs-jina.md` |
| ePrint 2026/1003 | **A+C** | 论文元数据/摘要 + `D:\Research\p2-zkp-literature-tmp\zk_vector_commitment_access_control\` |
| JISA 2024 Hu et al. / InvisiReveal | **A** | 摘要与出版商索引片段；ScienceDirect 全文被 CAPTCHA 拦截 |

> 证据诚实边界：ePrint 2026/1003 的 PDF 全文未取得；其“证明由 Bulletproof 风格模块实现”的依据来自作者代码仓库，且仓库明确声明 access proof 是**模拟的证明信封**。JISA 2024 只按摘要级处理。

---

## 2. 逐工作审查

### 2.1 JNCA 2023 — XACML + SSI + zkSNARK 私有属性访问控制

**文献**：Di Francesco Maesa, Lisi, Mori, Ricci, Boschi, *Self sovereign and blockchain based access control: Supporting attributes privacy with zero knowledge*, Journal of Network and Computer Applications 212 (2023) 103577.

**证据等级**：F（全文）。

**已验证机制**：

- 使用 XACML `SmartPolicy` 表达规则，把部分属性标为 `Private`，通过 ZoKrates 生成的 `zkVerifier` 执行私有属性谓词。
- 属性管理器（Attribute Manager）负责 ZoKrates trusted setup，生成电路、proving key 和 verifier 合约，并销毁 toxic waste。
- 私有属性谓词由若干 `Value Check` 组成；支持 Modular（一个检查一个 verifier）和 Monolithic（多个检查一个 verifier）两种部署形态。
- 主体身份链接使用：
  \[
  h^{attr}_{A}=H(val_A,\ nonce_A)
  \]
  其中 `nonce_A` 由属性管理器生成并私密交给主体，`h` 公开存入 AMContract。
- 电路内必须原子地同时检查：
  1. 私有属性谓词成立；
  2. `H(val_A, nonce_A)` 等于公开 hash metadata。
- 撤销通过属性管理器删除或更新 AMContract 中的 hash metadata 实现；旧证明因 metadata 不匹配而失败。
- 论文安全分析明确覆盖伪造属性值、旧证明、他人证明重放、从 metadata 反推属性、以及组合谓词推断。

**成本证据（论文原文）**：

- 单个 `zkVerifier` 部署约 1.1M gas，每增加一个 `Value Check` 约增加 60K gas。
- 单个 `Value Check` 的 SmartPolicy 评估约 280K gas。
- 50 个检查：Modular 约 12M gas，Monolithic 约 1.3M gas。
- proof 约 700 bytes，与检查复杂度无关。
- 单个检查的 proving key 约 11 MB，circuit `out` 约 97 MB；50 个检查分别约 636 MB 和 5 GB。
- 论文也明确隐私限制：公开策略结果会缩小属性取值集合；小集合 membership 或窄区间 range 会推断属性；跨请求链接依赖是否更换 DID/地址。

**对本问题的覆盖**：

| 维度 | 覆盖情况 |
|---|---|
| 隐藏属性 | 是，`val` 与 `nonce` 在证明内 |
| 隐藏策略 | 否，SmartPolicy/谓词部署在链上，结果公开 |
| 策略满足证明 | 是，每个 Private Attribute Predicate |
| 审批实例绑定 | 否；绑定的是主体地址/属性 metadata，不是某次审批 nonce 与 request_ref |
| 操作摘要绑定 | 否；无 IAM mutation request digest |
| 防重放 | 部分；依赖属性 metadata 更新和地址，不是审批 nullifier 消费账本 |
| Provider 执行证据 | 否 |
| Journal/恢复 | 否 |

**可借鉴点**：谓词检查与身份链接必须在同一个 verifier 中原子完成；这一经验直接支持 P2 中“策略满足 + 审批实例绑定 + nullifier 派生”应在同一 ZK relation 中闭合，而不是拆成可分别重放的外部检查。

**不可外推点**：JNCA 的 hash metadata 成功并不等于“审批实例可审计”。它证明的是属性值属于某个地址，而不是证明某次高影响 IAM 变更由具体审批授权。

---

### 2.2 ePrint 2026/1003 — 隐藏属性与策略的向量承诺访问控制

**文献**：*A Blockchain-Based Access Control Scheme with Hidden Attributes and Policies Using Vector Commitments and Zero-Knowledge Proofs*, IACR ePrint 2026/1003.

**证据等级**：A+C（摘要 + 作者公开实验代码；PDF 全文未取得）。

**摘要与代码可验证机制**：

- 属性向量和策略向量分别承诺：
  \[
  C_x=\operatorname{Commit}(x;r_x),\qquad C_y=\operatorname{Commit}(y;r_y)
  \]
- 访问关系归约为隐藏内积：
  \[
  \langle x,y\rangle = 0
  \]
- 作者代码实现了 `Setup`、`AttrAuth`、`PolicyUpload`、`ProveAccess`、`VerifyAccess`、`DecryptData` 六个算法。
- 代码使用 Ristretto255 向量 Pedersen 风格承诺、Ed25519、AES-GCM、内存链与云存储模拟器。
- 代码仓库明确声明：
  > The access proof is a **simulated Bulletproof-style proof envelope**, not a production Bulletproof implementation.
- 代码中的 statement 绑定字段为：
  ```text
  data_id, requester_id, requester_pk, Cx, Cy
  ```
- `REPRODUCTION_NOTES.md` 说明：论文没有给出 proof message layout、generator vectors、Fiat–Shamir challenge labels、relation-to-proof encoding、verifier equations，因此作者选择保留可运行协议流，但把证明层标记为可替换。

**对本问题的覆盖**：

| 维度 | 覆盖情况 |
|---|---|
| 隐藏属性 | 是，属性向量在承诺后 |
| 隐藏策略 | 是，策略向量也在承诺后 |
| 策略满足证明 | 目标关系是内积为零，但公开代码只模拟证明 |
| 审批实例绑定 | 否；statement 不绑定 approval nonce |
| 操作摘要绑定 | 否；只有 `data_id`，无 IAM request digest |
| 防重放 | 未见 approval-level nullifier/ledger |
| Provider 执行证据 | 否 |
| Journal/恢复 | 否 |

**可借鉴点**：属性与策略同时隐藏是本问题的重要基线；不能把“公开策略 ID + 隐藏属性”误称为双向隐藏。

**不可外推点**：由于代码证明层是模拟器，不能把该工作当作“可复用的生产 ZK 访问控制实现”。本文只把它作为证明关系形态的近邻基线。

---

### 2.3 W3C VC-DI BBS Cryptosuites v1.0 — 选择性披露与不可链接派生证明

**规范**：W3C, *Data Integrity BBS Cryptosuites v1.0*.

**证据等级**：F（完整规范文本）。

**已验证机制**：

- 规范明确：BBS signatures provide selective disclosure and unlinkable derived proofs。
- BBS proof 是关于 BBS signature 知识的零知识证明：
  > a BBS proof is a zero knowledge proof of knowledge of a BBS signature.
- 验证需要原始 issuer public key，以及按正确顺序排列、未被修改的 revealed BBS messages。
- 支持 holder binding、credential-bound pseudonyms、holder binding and pseudonyms 等可选特性。
- 隐私限制明确：BBS proof 本身具备 unlinkability，但选择性披露仍可能通过两类工件产生可链接性：
  1. 原始 signed messages 总数；
  2. revealed statements 的 indexes。
- 规范建议使用 padding 等缓解手段。

**对本问题的覆盖**：

| 维度 | 覆盖情况 |
|---|---|
| 隐藏属性 | 是，对非披露字段 |
| 隐藏策略 | 否；BBS 证明“签名消息知识/披露子集”，不证明任意策略谓词 |
| 策略满足证明 | 否，需额外 ZKP 或外部判断 |
| 审批实例绑定 | 否 |
| 操作摘要绑定 | 否；`presentationHeader` 可承载上下文，但规范本身不定义 IAM operation digest |
| 防重放 | 可通过 presentation header/context 辅助，但规范不提供审批消费账本 |
| Provider 执行证据 | 否 |
| Journal/恢复 | 否 |

**可借鉴点**：BBS 是选择性披露/不可链接凭证基线的上限参考。若只需要隐藏部分身份字段，BBS 可能比通用 ZKP 更轻；但本问题还需要“策略满足 + 操作实例绑定”，单靠 BBS 不足。

**不可外推点**：不能把 BBS 的不可链接派生证明等同于“任意策略隐私证明”，也不能把 presentation header 等同于审批 nonce 消费语义。

---

### 2.4 JISA 2024 — InvisiReveal 匿名访问与问责

**文献**：Qiwei Hu, Chenyu Huang, Guoqiang Zhang, Lingyi Cai, Tao Jiang, *Towards accountable and privacy-preserving blockchain-based access control for data sharing*, Journal of Information Security and Applications 85 (2024) 103866. DOI: 10.1016/j.jisa.2024.103866.

**证据等级**：A（摘要 + 出版商索引片段；全文被 CAPTCHA 拦截）。

**摘要级可确认机制**：

- InvisiReveal 目标是在无额外信任假设下同时实现 permission invisibility、access anonymity 和 accountability。
- 使用 ABAC；链上只记录 attribute commitments，attribute values 保密。
- 用户用 ZKP 生成匿名凭证认证请求。
- 设计 Blockchain-oriented Verifiable Commitment（BC-VC），把可追踪 tag 的承诺放到链上；在 victim user 与 blockchain 协作下可以打开恶意请求者的身份。
- 摘要/索引片段称访问请求验证在 5 ms 内。
- 出版商索引片段补充：实现使用 arkworks 的 zk-cred、Poseidon、Groth16、BFT-SMaRt/Java。

**对本问题的覆盖**：

| 维度 | 覆盖情况 |
|---|---|
| 隐藏属性 | 是，属性承诺上链 |
| 隐藏策略 | 摘要提到 permission invisibility，但不能仅凭摘要确认其完整语义 |
| 策略满足证明 | 是，ZKP 匿名认证访问请求 |
| 审批实例绑定 | 未见；问责单位是 access request / traceable tag |
| 操作摘要绑定 | 未见 IAM mutation request digest |
| 防重放 | 摘要级未给出审批 nullifier |
| Provider 执行证据 | 否 |
| Journal/恢复 | 否 |

**可借鉴点**：匿名性与问责并非必然冲突；可追踪 tag 的承诺—打开机制可作为审计设计参考。

**不可外推点**：问责目标是“识别恶意请求者”，而本文需要的是“在不泄露身份的前提下验证某次审批授权了具体执行实例”。两者不同。BC-VC 的 opening 语义也不能替代操作实例绑定。

---

### 2.5 IEEE 2025 — KYC-compliant on-chain permissioning with commit-and-prove

**文献**：Fabian Piper, Karl Wolf, Jonathan Heiss, *Privacy-Preserving On-chain Permissioning for KYC-Compliant Decentralized Applications*.

**证据等级**：F（全文）。

**已验证机制**：

- 结合 SSI、ZKP、ABAC/XACML，在公开链上执行策略决策。
- 定义 subject、owner、issuer；VC 由 issuer 签名，subject 生成 `VP_ZK`，owner 的 PDP verifier 在链上验证。
- 电路验证三类检查：
  1. key binding；
  2. credential authenticity；
  3. compliance check。
- 论文 Algorithm 1：
  ```text
  Public Input:  η, H, aux
  Private Input: VC, pkS, ση
  1: (pkI, CL, σCL) := VC
  2: DSVerify(pkS, ση, η)
  3: for i in {1,...,length(CL)}:
  4:   (pkS', attr) := CLi
  5:   assert(pkS = pkS')
  6:   assert(Hi = hash(CLi))
  7:   CompCheck(attr, Ci, aux)
  ```
- commit-and-prove 把 issuer authenticity check 移到电路外；key binding 和 compliance 仍在电路内。
- 支持 equality、range、membership、time-dependent 证明。
- 16 条件实验表：
  ```text
  equal:      witness 19.44s, setup 27.84s, prove 26.35s
  cp-equal:   witness  8.77s, setup 12.12s, prove 10.99s
  member:     witness 43.27s, setup 85.20s, prove 75.19s
  cp-member:  witness 32.58s, setup 58.07s, prove 52.34s
  ```
- 论文总结：commit-and-prove 对 range/equality 约减少 50% 时间，对 membership 约减少 25%；但 `vkZK` 大小无改善，链上签名验证带来额外 gas。
- 隐私限制：小范围/小集合会推断属性；commit-and-prove 的链上签名验证可能带来链接性；subject DID/属性不直接披露。

**对本问题的覆盖**：

| 维度 | 覆盖情况 |
|---|---|
| 隐藏属性 | 是 |
| 隐藏策略 | 部分；策略条件以公开输入/承诺辅助，论文仍公开策略决策结果 |
| 策略满足证明 | 是，支持多类谓词 |
| 审批实例绑定 | 否；nonce η 是 holder challenge，不是审批 nonce |
| 操作摘要绑定 | 否；绑定函数 id/function，不绑定 IAM mutation request digest |
| 防重放 | 部分；有 nonce/challenge，但不是审批消费账本 |
| Provider 执行证据 | 否 |
| Journal/恢复 | 否 |

**可借鉴点**：commit-and-prove 是降低电路成本的重要工程基线；但把 issuer 签名验证移出电路会改变隐私与信任边界，必须在 P2.1 中显式记录。

**不可外推点**：链上 permission proof 成功不等于 Provider 实际执行了相应 IAM mutation，更不等于恢复证据存在且绑定。

---

## 3. 横向能力矩阵

符号：`Y` = 明确覆盖；`P` = 部分覆盖；`N` = 未覆盖/未取得证据；`?` = 摘要级无法确认。

| 工作 | 隐藏属性 | 隐藏策略 | 策略满足证明 | 审批实例绑定 | 操作摘要绑定 | 审批级防重放 | Provider 执行证据 | Journal/恢复 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| JNCA 2023 | Y | N | Y | N | N | P | N | N |
| ePrint 2026/1003 | Y | Y | P（代码为模拟证明） | N | N | N | N | N |
| W3C BBS | Y | N | N | N | N | P | N | N |
| JISA 2024 | Y | ? | Y | N | N | ? | N | N |
| IEEE 2025 | Y | P | Y | N | N | P | N | N |
| **P2 目标关系** | Y | Y | Y | Y | Y | Y | **分离验证** | **兼容恢复** |

> “P2 目标关系”中的 Provider 执行证据刻意不写成 `Y`：授权证明不能证明执行。正确写法是 `VerifyAuth` 与 `VerifyProviderEvidence` 分离，二者共同满足时才可说“该实例既获授权且有执行证据”。

---

## 4. 与本问题最接近的三条技术路线

### 路线 A：普通数字签名授权

审批者对 `(request_ref, request_digest, operation, target, nonce, expiry)` 签名，审计者验签。

- 优点：最便宜、语义清楚、实例绑定强。
- 缺点：审计者必须看到身份、字段和策略上下文；不适合隐藏敏感信息。
- 结论：是必须保留的强基线，不是本问题的创新点。

### 路线 B：哈希承诺 + 签名 / BBS 选择性披露

只披露必要字段，或披露凭证子集。

- 优点：减少明文暴露；BBS 有不可链接派生证明。
- 缺点：
  - 哈希承诺打开后仍暴露原值；
  - 不承诺打开时无法证明谓词满足；
  - BBS 不证明任意策略满足；
  - signed messages 总数和 revealed indexes 可能链接；
  - 不解决审批实例与执行证据分离。

### 路线 C：通用 ZKP + nullifier + 执行证据分离

在电路内证明凭证有效、策略满足、范围覆盖、`h_req`/`h_bind` 绑定和 nullifier 派生；公开只暴露审计所需句柄。

- 优点：唯一同时覆盖“隐私 + 策略满足 + 实例绑定”的路线。
- 缺点：证明成本、密钥管理、trusted setup、撤销状态、nullifier 域分离都更复杂。
- 结论：本阶段选择 C 作为**最小原型候选**，但不声称性能或生产优势。

---

## 5. 可主张与不可主张的贡献边界

### 可以主张（需在 P2.1 之后由实验支撑）

- 把凭证有效性、策略满足、审批实例绑定、操作摘要绑定和防重放 nullifier 放进同一个 ZK relation。
- 明确区分授权证明与 Provider 执行证据，避免 `VerifyAuth ⇒ Executed` 的错误推断。
- 让独立审计者只看到操作实例句柄与必要公开输入，而不是敏感身份/策略字段。
- 保持与现有 Journal RESULT / Receipt / Provider event 恢复链的可关联关系。

### 不可主张

- 首个把 ZKP 用于访问控制/IAM/KYC/属性隐私的工作。
- 首个隐藏属性或策略的工作。
- 首个使用 nullifier 防重放的工作。
- 首个做匿名问责的工作。
- 任何 soundness、zero-knowledge、匿名性、性能或生产安全性的形式化证明。
- 授权证明本身意味着 Provider 已执行、状态已改变或恢复证据完整。

---

## 6. P2.0 判断

相关工作并未关闭本问题，但关闭的是“宽泛的创新性声明”。剩余空间是**窄而明确的组合与实例绑定关系**：

\[
R_{\text{auth}}(x,w)=1
\]

其中 `x` 只含操作实例句柄、承诺/nullifier/时间等公开值；`w` 含凭证、策略、审批和请求字段；同时必须有独立的执行证据验证路径。

**结论**：`RELATED_WORK_GAP = NARROW_BUT_NONEMPTY`，允许进入 P2.1 最小原型；`PAPER_GO = NO`。
