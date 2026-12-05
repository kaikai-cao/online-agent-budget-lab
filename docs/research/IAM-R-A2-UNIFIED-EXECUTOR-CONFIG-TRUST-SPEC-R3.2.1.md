# IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.1

**统一 Executor 配置信任协议规范（R3.2.1 定向设计修订版）**

- **目标状态**：`READY_FOR_R3_2_1_INDEPENDENT_REVIEW`
- **性质**：纯协议级定向设计修订；仅新增本文档一份，不修改源码、测试、R3/R3.1/R3.2 规范或任何独立审查报告。
- **上游对象**：`docs/research/IAM-R-A2-UNIFIED-EXECUTOR-CONFIG-TRUST-SPEC-R3.2.md`（Blob `8f49a03dd49ec33a5a7e9c4ca7e25729a9c5b7b5`，1230 行）。R3.2 的独立核查结论（本任务包给出）指出 C7-A / C7-B / C10 仍存在实质问题，C8 / C9 的未决状态须准确固化。
- **仓库基线**：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，BASE `b5cc12a2553f9fcf97c89ea3e010f48e691637a9`，parent `bed3df532bfdee89875e049666635c040d0424bc`。
- **R-A2 历史源码审计基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`（所有 `SRC` 行号对应此固定提交，经 `git show 305a7d6:<path>` 本轮实际读取，未用当前 HEAD 替代）。
- **证据等级**：`SRC` 源码实际机制 / `ARCH` 协议设计与逻辑推论 / `TEST` 测试源码断言 / `TEST-RUN` 实际运行结果（**本轮无**）/ `UNKNOWN` 缺证据 / `TODO` 未来实现 / `DEPLOY-UNKNOWN` 生产部署未证实。

> **边界声明（先行）**：本文件是设计协议，不是实现，不是形式化证明，不是审查通过。完成本文件仅表示可进入下一轮独立设计审查。**不**代表 R3.2.1 已通过独立审查，**不**代表 H1′/H2 `DESIGN_HOLD` 已解除，**不**代表协议已实现或达到生产安全。

---

## 0. 执行摘要

### 0.1 本轮定向修订裁决（先给结论）

| 项 | R3.2 遗留问题 | R3.2.1 修订 | 修订后诚实状态 |
|---|---|---|---|
| **C7-A** | §8.2 用 `record_digest` 判断同版本冲突；同一配置版本的合法重新激活因 `activation_id`/`sequence`/`commit_evidence` 变化导致 `record_digest` 不同，被误判为 `FORK_SAME_VERSION`。异常序号统一 `-1` 排序，扫描输入不确定。 | 区分 `record_digest` / `config_content_identity` / `manifest_digest` / `activation_id`；同版本冲突改比**配置内容等价元组** `(service_config_digest, executor_config_digest, manifest_digest)`（§4.2–§4.3）；新增确定性扫描输入规则（§4.4）与完整伪代码（§4.5）。 | 算法层 `ESTABLISHED`（`ARCH`）；仍无法证明"曾服务更高版本但记录整体丢失"的本机场景 `UNKNOWN`。 |
| **C7-B** | §9.1 把 commit 与 `served_watermark` 放在"同一原子/同等级持久边界"，但未指明由何种实际存储机制提供，属理想化原子条件。 | 比较 5 种存储方案（§5.2），选定**主方案：单一 append-only journal，单条 commit record 同时承载 commit 证据与 served 授权**（§5.3），使二者处于同一条记录、同一次写入；重定 P0–P4 持久等级（§5.4）；首次副作用准入严格时序（§5.5）；12 场景故障矩阵（§5.6）。 | **承诺模型（进程崩溃）内 `ESTABLISHED`**；OS 崩溃/断电/快照/管理员回滚 `NOT_ESTABLISHED`，须外部见证（当前 `DEPLOY-UNKNOWN`）。 |
| **C8** | P3 已保留 `NOT_ESTABLISHED`，但 P3′ 的 10 类崩溃/分区/时钟/密钥场景未逐一推演，最大陈旧窗口/检测/停服/恢复条件不完整。 | 严格区分 P3 与 P3′ 并明确 `P3′ != P3`（§6.1）；P3′ 独立推演 10 场景表（§6.2–§6.3）；明确最大陈旧窗口、检测机制、停服时机、恢复条件。 | **P3 `NOT_ESTABLISHED`（原义保留）**；P3′ `ESTABLISHED_UNDER_ASSUMPTIONS`（决定性前提见 §6.4），不冒充 P3。 |
| **C9** | 已按序求值更正，但未列明"哪些 L1 结论不能从现有源码推出"、canonical ordering 需要什么输入、四类证据区别。 | 明确 `DaclView` 不保序的影响清单（§7.2）、canonical 检查输入要求（§7.3）、形状/模型计算/API/真实账户四类证据区分（§7.4）、逐项边界表（§7.5）。 | L1 可推出项 `ARCH`/`TEST`；依赖顺序/owner/PROTECTED 的项 `UNKNOWN`/`TODO`；L2/L3 `UNKNOWN`。 |
| **C10** | §5.1 称"信任根不放可变状态"，§5.2 却把 `sequence`/`activation_id`/`epoch`/`revocation_epoch` 放入同一 Schema，自相矛盾。 | 拆三层：Trust Root（稳定锚）/ Activation State（动态激活）/ Commit-Witness State（提交与见证）（§8.1–§8.3）；逐字段类型、可变性、写入者、验证者、生命周期、摘要/签名/恢复参与性（§8.4）；重新统计 23 字段（取代 R3.2 的"18 字段"）。 | 分层定义 `ARCH`；实际安装与保护 `DEPLOY-UNKNOWN`。 |

### 0.2 三个最高优先级判断

1. **C7-B 是最高优先级**：本轮不停留在"定义原子条件"，而是选定**单一记录承载 commit 与 served 授权**这一具体存储机制，使"原子性"落到一条记录的 append + flush。在承诺的进程崩溃模型内，已提交记录不会消失，因此不会回退到旧版本；超出该模型的掉电/快照/管理员回滚明确 `NOT_ESTABLISHED`，不事后掩盖。
2. **不掩盖 P3**：P3′ 的租约协议即便可实现，也只是有界陈旧性；P3 原义保留 `NOT_ESTABLISHED`，绝不因 P3′ 成立而改写。
3. **仍是设计阶段**：无实现、无生产装配、无测试运行；所有保证为 `ARCH` 或条件推论，实测为 `UNKNOWN`/`TODO`。

### 0.3 审查发现 → 修订位置映射表（任务包 §3 要求）

| 审查发现 | R3.2 位置 | 根本问题 | R3.2.1 修订位置 | 验收方式 |
|---|---|---|---|---|
| C7-A | §8.2（第 300、324–326、337、290 行） | 同版本用 `record_digest` 比较；异常序号 `-1` 排序致输入不确定 | §4.2 摘要分层；§4.3 六类情形；§4.4 输入确定性；§4.5 完整伪代码 | 逐条对照六类情形与 12 类输入异常；验证 `effective_min` 不在任何判据中 |
| C7-B | §9.1（第 456–458 行）、§9.4、§9.5 | "同一原子边界"无存储机制支撑 | §5.2 五方案比较；§5.3 主方案；§5.4 P0–P4；§5.5 准入；§5.6 故障矩阵 | 逐场景推演崩溃点；主方案须有具体存储机制 |
| C8 | §12.3、§11、§12.4 | P3′ 未独立推演，陈旧窗口/检测/停服/恢复不完整 | §6.1 区分；§6.2–§6.3 十场景；§6.4 裁决 | 十场景逐项；P3′ 不冒充 P3 |
| C9 | §13.4–§13.5 | DaclView 不保序影响清单缺失；四类证据未区分 | §7.2 影响清单；§7.3 输入要求；§7.4 证据区分；§7.5 边界表 | 证据分类审查：L1 可推项与不可推项分明 |
| C10 | §5.1–§5.2（第 133–158 行）、§14 | 稳定/动态字段混放，"18 字段"计数未核对 | §8.1–§8.3 三层；§8.4 字段表；§8.5 重新计数 23 字段 | Schema 分层验收；字段逐一解释 |

---

## 1. Scope and Non-goals

### 1.1 范围内
- C7-A：确定性恢复扫描的同版本判定修复、输入确定性、完整伪代码（§4）。
- C7-B：存储方案比较与主方案选定、Commit Point、P0–P4 持久等级、首次副作用准入、故障矩阵（§5）。
- C8：P3/P3′ 严格区分与 P3′ 独立推演（§6）。
- C9：Windows ACL 证据边界固化（§7）。
- C10：信任根三层 Schema（§8）。
- P1–P6 性质总表（§9）、故障时序（§10）、R3.2→R3.2.1 差异表（§11）、未决问题（§12）、审查检查点（§13）。

### 1.2 范围外（明确不推进）
| 范围外项 | 状态 |
|---|---|
| `src/`、`tests/`、生产装配、IPC 修改 | 禁止；本阶段唯一新增文件为本文档 |
| R3.2 原文、R3.1 原文、任何审查报告 | 禁止修改，Blob 保持不变 |
| 外部见证服务 / TPM / 单调计数器的具体实现 | `TODO`/`UNKNOWN`；仅定义协议接口与依赖条件 |
| 真实 Windows 多账户 AccessCheck 实测 | `UNKNOWN`；本轮无 `TEST-RUN` |
| 形式化验证 / 可证明安全 | 未做；`ARCH` 仅为协议推论 |
| 解除 H1′/H2、进入 R-B/R-C、宣称生产安全 | 明确不宣称 |

---

## 2. 证据分类（全文强制，任务包 §11）

| 等级 | 含义 | 本轮使用约束 |
|---|---|---|
| `SRC` | 直接从固定基线 `305a7d6` 读取的源码事实 | 仅用于 §3 表；设计对象（commit record、信任根、水印、租约）一律不得标 `SRC` |
| `ARCH` | 协议设计与逻辑推导 | 不是实现，不是形式化证明 |
| `TEST` | 测试源码中的断言存在 | 本轮未新增测试；引用既有断言须注明来自 R3.1/R3.2 |
| `TEST-RUN` | 实际运行结果 | **本轮无**；全文不得出现"实测通过" |
| `UNKNOWN` | 当前无法确认 | Windows 行为、掉电持久性、TPM/见证能力、整机回滚可检测性 |
| `TODO` | 后续实现或验证 | 信任根/commit/水印/门控/幂等实现、DaclView 顺序扩展 |
| `DEPLOY-UNKNOWN` | 生产部署未验证 | 见证服务/TPM/密钥安装/`min_base` 建立/生产装配 |

**纪律硬规则**：不得把设计写成已实现；不得把 API 成功写成掉电持久；不得把 Executor 最终拒绝写成 Service 系统级门控；不得把租约有效写成对端实时 ACTIVE；不得把 `P3′` 写成 `P3`；不得把本文档完成写成协议通过审查；不得把 Workbuddy 旧报告当作独立证据（本轮引用 R3.2 仅为修订对象，非证据）。

---

## 3. 固定源码事实（基线 `305a7d6`，本轮 `git show` 实读，`SRC`）

| 符号 / 位置 | 事实 | 等级 |
|---|---|---|
| `canonical.py` `canonical_json_bytes` | `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")`；类型/值错误抛 `ValueError` | `SRC` |
| `canonical.py` `digest` / `is_sha256` | `digest = "sha256:" + sha256_hex(value)`；`is_sha256` 校验 71 字符与十六进制 | `SRC` |
| `canonical.py` `verify_signature` | Ed25519 `key.verify(b64decode(sig), canonical_json_bytes(payload))`，失败抛 `ValueError`；**验签函数，非 digest 原语** | `SRC` |
| `journal_fileacl.py:149-163` `DaclView` | `allow`/`deny` 为「SID → 所有匹配 ACE mask 的 OR」；`unparsed` 记录无法解释的 ACE 类型；注释明确**不保留 ACE 顺序** | `SRC` |
| `journal_fileacl.py` `read_dacl` | NULL DACL 表示为 `{"S-1-1-0": GENERIC_ALL}`；逐 ACE 读 `AceType`，仅处理 ALLOW/DENIED，OR 合并；**丢弃 owner，不检查 PROTECTED_DACL** | `SRC` |
| `journal_fileacl.py` `dacl_problems` | 规则 1 = `allowed_sids` 至少一个**非零** allow mask（非 Read 覆盖）；规则 2 allowlist；规则 3 forbidden；规则 4 DENY 主体/强度；规则 5 unparsed 失败 | `SRC` |
| `journal_identity.py` `from_config_file` | 参数 `service_sid`, `allowed_sids`, `forbidden_write_sids`；**不传 `forbidden_read_sids`**；要求 `allowed_sids == (service_sid,)` | `SRC` |
| `journal.py:36-43` | 源码注释明确："separate file + separate key" 仅组件隔离；**不证明抗回滚**；真正抗回滚需独立信任域，是部署要求 | `SRC` |
| `journal.py` `AuthorityJournal` | 注入**单一** `verify_key`，无密钥历史/状态机制 | `SRC` |
| `journal_service.py` `_get_entries_from` | 验签后 `_require_entry_owner` 做归属检查；异属整次 `READ_FORBIDDEN`，不返回过滤子集 | `SRC` |

**不可证明边界（先声明，后文展开）**：本机软件无法抵抗 OS/Administrators/SYSTEM 失陷、整机快照/管理员回滚（§5.4、§10）；本机文件 API 成功（`write`/`flush`/rename/SQLite commit）**不等于**掉电持久（§5.4）；`DaclView` 形状检查不等于 Windows AccessCheck，更不等于真实账户访问（§7）。

---

## 4. C7-A：确定性恢复扫描算法（完整修订）

### 4.1 根因复盘

R3.2 §8.2 第 300/324–326/337 行使用：

```python
seen_digest_for_version = {}                       # config_version -> record_digest
if r.config_version in seen_digest_for_version:
    if seen_digest_for_version[r.config_version] != r.record_digest:
        return RECOVERY_REQUIRED("FORK_SAME_VERSION")
seen_digest_for_version[r.config_version] = r.record_digest
```

`record_digest = digest(canonical(record_without_signature_and_record_digest))` 覆盖**全部**字段（含 `activation_id`、`strict_sequence`、`previous_record_digest`、`joint_decision_digest`、`commit_evidence`、`decided_by`）。因此：同一配置版本 v2 在决定被撤销后重新决定、或 epoch 推进后**合法重新激活**，会产生新的 `activation_id`/`sequence`/`record_digest`，但配置**内容**完全相同。用 `record_digest` 比较会把这种合法重新激活误判为配置分叉，属实质缺陷。此外，第 290 行对无法解析序号统一赋 `-1` 再排序，导致同 `-1` 记录的相对顺序依赖目录枚举顺序，违反"相同逻辑输入产生相同判定"。

### 4.2 摘要分层（A1：四个概念必须分离）

| 概念 | 定义 | 覆盖范围 | 用途 |
|---|---|---|---|
| `record_digest` | `digest(canonical(record_without_signature_and_record_digest))` | 整条 Commit Record（含 sequence、activation_id、evidence、签名域外全部字段） | 记录身份、前序链、签名覆盖；**不得**用于同版本配置冲突判定 |
| `config_content_digest` | 对配置体逐端计算：`service_config_digest = digest(canonical(service_config_body))`、`executor_config_digest = digest(canonical(executor_config_body))` | 仅配置内容 | 同版本配置等价性判定 |
| `manifest_digest` | `digest(canonical(manifest_without_signature))` | 配置清单（不含签名） | 同版本配置等价性判定；绑定两端配置 |
| `activation_id` | 单次激活标识，deployment 内严格单调、不复用 | 激活事件 | 区分同一配置的多次合法重新激活 |

**配置内容等价元组**（同版本冲突判定的唯一依据）：

```python
def config_content_identity(r):
    return (r.service_config_digest, r.executor_config_digest, r.manifest_digest)
```

理由：`record_digest` 会随决定/证据/序号变化而变化，即使配置内容不变；而 `config_content_identity` 只随配置内容（含清单）变化，正是"配置是否分叉"的语义对象。

### 4.3 六类情形的明确判定（A1）

| 编号 | 情形 | 判定 | 恢复状态 |
|---|---|---|---|
| E1 | **同版本、同配置内容、不同 `activation_id`** | 合法重新激活（不是分叉）；纳入有效前缀；`activation_id` 仍须严格单调（§4.5 步骤 2.6） | 正常，取最新为 `current_commit` |
| E2 | **同版本、不同配置内容**（`config_content_identity` 不同） | 配置分叉 | `RECOVERY_REQUIRED("FORK_SAME_VERSION")` |
| E3 | **不同版本、相同配置内容** | 合法（例如仅清单/元数据版本推进而配置体不变）；按 `config_version` 单调规则处理 | 正常纳入 |
| E4 | **同 `activation_id`、不同 `record_digest`** | 激活标识复用 = 重放或分叉 | `RECOVERY_REQUIRED("ACTIVATION_ID_REUSE")` |
| E5 | **相同 `record_digest`、不同存储位置** | 同一逻辑记录的冗余副本：去重为一条；须字节级完全一致，否则 `DUPLICATE_RECORD_CONTENT_MISMATCH` | 正常（幂等去重） |
| E6 | **同序号但不同前序摘要**（同一 `expected_seq` 位置争用两条记录） | 分叉；禁止"先到者入前缀" | `RECOVERY_REQUIRED("FORK_AT_SEQUENCE")` |

> E1 是本次修复的核心：R3.2 会把它误判为 E2。E5 保证多副本不因存储位置不同被误判为分叉。

### 4.4 确定性扫描输入规则（A2）

1. **目录枚举顺序不参与安全判定**：枚举后按全序键 `(strict_sequence, record_digest, canonical_bytes_hex)` 字典序排序；解析失败的记录不进入该排序（见第 2 条）。禁止依赖文件系统返回顺序。
2. **无法解析序号 / 解析失败**：设独立 `UNPARSEABLE` 集合；只要存在任一非 `.tmp` 正式文件解析失败，立即 `RECOVERY_REQUIRED("PARSE_FAIL")`，**不**赋 `-1`、**不**"排序后跳过"。
3. **重复序号**：输入阶段按 `strict_sequence` 分组；同序号且 `record_digest` 不同 → `RECOVERY_REQUIRED("DUP_SEQUENCE")`；同序号且 `record_digest` 相同 → 按 E5 去重。
4. **重复 `activation_id`**：不同 `record_digest` 共享同一 `activation_id` → `RECOVERY_REQUIRED("ACTIVATION_ID_REUSE")`（E4）。
5. **重复文件名 / 多位置同一记录**：按 `record_digest` 去重；同 digest 不同 canonical 字节 → `RECOVERY_REQUIRED("DUPLICATE_RECORD_CONTENT_MISMATCH")`。
6. **缺失 / 损坏 / 分叉记录**：缺失走 `SEQ_GAP`（§4.5 步骤 2.1）；损坏走第 2 条；分叉走 E2/E4/E6。
7. **扫描期间新增记录或文件被替换**：采用**双阶段稳定快照**——
   - 阶段 A：枚举 `commit_dir` 正式文件，为每个文件记录 `(path, size, mtime, bytes_digest)` 并读取不可变字节副本；
   - 阶段 B：仅对阶段 A 的字节副本执行扫描；
   - 阶段 C：扫描结束后重新枚举并与阶段 A 快照比对；任一差异（新增/删除/字节变化）→ `RECOVERY_REQUIRED("SCAN_INPUT_CHANGED")`。
   - 无法获得稳定快照（如读取中途文件被替换且无法重读一致副本）→ `RECOVERY_REQUIRED("NO_STABLE_SNAPSHOT")`。
   - 目录锁 / 文件锁的具体 Windows 机制本轮不指定（本机锁对恶意管理员无效，属 §3 失陷边界），标 `TODO`/`UNKNOWN`。
8. **规范化、摘要、比较顺序**：所有对象先用 `canonical_json_bytes`（§3，`SRC`）规范化再算 `digest`；摘要按规范 hex 字符串比较；全序键按字典序；同一性判定先比 `record_digest` 再比 canonical 字节。
9. **硬规则**：禁止"排序后跳过异常记录"；禁止"选最大合法版本继续运行"；禁止用异常哨兵值（如 `-1`）参与排序。无法确定输入完整性 → `RECOVERY_REQUIRED`。

### 4.5 完整伪代码（A3，替换 R3.2 §8.2 全文）

```python
def recover(trust_root, commit_dir, served_authorization):
    # ---------- 阶段 0：信任根前置（外部信任前提） ----------
    if not trust_root_schema_ok(trust_root):          return RR("TRUST_ROOT_SCHEMA")
    if not trust_root_signature_ok(trust_root):       return RR("TRUST_ROOT_SIG")
    if trust_root.state in {"REVOKED", "COMPROMISED"}: return RR("TRUST_ROOT_STATE")
    if served_authorization.deployment_id != trust_root.deployment_id:
        return RR("AUTH_DEPLOYMENT_MISMATCH")

    # ---------- 阶段 1：确定性输入快照（§4.4） ----------
    snap = take_stable_snapshot(commit_dir)           # path -> (size, mtime, bytes, digest)
    if snap is None:                                  return RR("NO_STABLE_SNAPSHOT")
    formal = [f for f in snap if is_final_path(f) and not is_tmp(f)]
    records = []
    unparseable = []
    for f in formal:
        r = parse_canonical(snap[f].bytes)            # 一次读取不可变副本
        if r is None:
            unparseable.append(f)
        else:
            records.append((f, r))
    if unparseable:                                   return RR("PARSE_FAIL")   # 不赋 -1、不跳过

    # 输入阶段去重与冲突检测（E4/E5）
    by_digest = {}
    for f, r in records:
        d = r.record_digest
        if d in by_digest:
            if by_digest[d].canonical_bytes != r.canonical_bytes:
                return RR("DUPLICATE_RECORD_CONTENT_MISMATCH")
            continue                                  # E5 冗余副本，去重
        by_digest[d] = r
    uniq = list(by_digest.values())

    seq_groups, activation_seen = {}, {}
    for r in uniq:
        seq_groups.setdefault(r.strict_sequence, []).append(r)
    for seq, group in seq_groups.items():
        if len(group) > 1:                            return RR("DUP_SEQUENCE")
    for r in uniq:
        if r.activation_id in activation_seen and activation_seen[r.activation_id].record_digest != r.record_digest:
            return RR("ACTIVATION_ID_REUSE")          # E4
        activation_seen[r.activation_id] = r

    uniq.sort(key=lambda r: (r.strict_sequence, r.record_digest, r.canonical_bytes_hex))  # 全序，§4.4.1

    # ---------- 阶段 2：从创世逐条验证连续前缀 ----------
    valid_prefix = []
    expected_seq = 1
    prev_digest = GENESIS_DIGEST(trust_root)
    last_activation = 0
    last_config_version = trust_root.min_base - 1
    seen_identity_for_version = {}                    # version -> config_content_identity（非 record_digest）
    for r in uniq:
        # 2.1 严格序号（不使用 effective_min）
        if r.strict_sequence != expected_seq:         return RR("SEQ_GAP_OR_REORDER")
        # 2.2 前序摘要链
        if r.previous_record_digest != prev_digest:   return RR("PREV_DIGEST_MISMATCH")
        # 2.3 记录摘要自洽
        if r.record_digest != digest(canonical(without_sig_and_digest(r))):
            return RR("RECORD_DIGEST_MISMATCH")
        # 2.4 部署匹配
        if r.deployment_id != trust_root.deployment_id: return RR("DEPLOYMENT_MISMATCH")
        # 2.5 签名
        if not signature_valid(r, trust_root):         return RR("SIGNATURE_INVALID")
        # 2.6 激活 id 严格单调（E4 已在输入阶段检测复用）
        if r.activation_id <= last_activation:         return RR("ACTIVATION_NOT_MONOTONIC")
        # 2.7 版本单调（下界用 min_base，不用 effective_min）
        if r.config_version < trust_root.min_base:     return RR("VERSION_BELOW_BASE")
        if r.config_version < last_config_version:     return RR("VERSION_REGRESSION")
        # 2.8 同版本配置内容等价性（§4.2/§4.3，核心修复）
        ci = config_content_identity(r)
        if r.config_version in seen_identity_for_version:
            if seen_identity_for_version[r.config_version] != ci:
                return RR("FORK_SAME_VERSION")        # E2：仅内容不同才算分叉
            # E1：同版本同内容不同 activation_id -> 合法重新激活，继续
        # 2.9 双摘要 + 共同决定绑定
        if not dual_digest_bound(r):                   return RR("DUAL_DIGEST_UNBOUND")
        if not joint_decision_bound(r):                return RR("JOINT_DECISION_UNBOUND")
        # 2.10 提交证据（含 served 授权签名，见 §5.3）
        if r.commit_evidence_result != "VALID":        return RR("COMMIT_EVIDENCE_INVALID")
        if not served_authorization_valid(r, served_authorization):
            return RR("SERVED_AUTH_MISMATCH")         # §5.5 单记录一致性

        # 2.11 纳入有效前缀
        valid_prefix.append(r)
        seen_identity_for_version[r.config_version] = ci
        expected_seq += 1
        prev_digest = r.record_digest
        last_activation = r.activation_id
        last_config_version = r.config_version

    # ---------- 阶段 3：尾部完整性 ----------
    if any(r.strict_sequence >= expected_seq for r in uniq):
        return RR("TRAILING_RECORDS_AFTER_TRUNCATION")

    # ---------- 阶段 4：单向派生（扫描之后） ----------
    effective_min = max(trust_root.min_base,
                        max((r.config_version for r in valid_prefix), default=trust_root.min_base))
    current = valid_prefix[-1] if valid_prefix else None
    if current is None:
        return RecoveryResult(effective_min, None, SERVABLE=False, state="RECOVERY_REQUIRED")

    # ---------- 阶段 5：稳定快照复核（§4.4.7） ----------
    if not snapshot_unchanged(snap, commit_dir):       return RR("SCAN_INPUT_CHANGED")

    # ---------- 阶段 6：撤销检查 ----------
    if is_revoked(current, trust_root):                return RR("CURRENT_REVOKED")

    return RecoveryResult(
        effective_min=effective_min,
        valid_prefix=valid_prefix,
        current_commit=current,
        currently_authorized=current,
        SERVABLE=True,
        state="ACTIVE",
    )
```

### 4.6 单向依赖与历史/当前分离（保留 R3.2 正确部分）

- 依赖方向：`min_base`（独立锚点，`SRC`/`ARCH`）→ 扫描判据（序号/前序链/签名/摘要/内容等价/证据）→ `valid_prefix` → 单向派生 `effective_min`。`effective_min` **不得**出现在 §4.5 任何判据中。
- `HISTORICALLY_VALID(r) = r ∈ valid_prefix`；`CURRENTLY_AUTHORIZED(r) = HISTORICALLY_VALID(r) ∧ r == current_commit ∧ r.config_version >= effective_min ∧ not is_revoked(r)`。
- 历史合法性不推出当前可用；禁止从"历史合法"推导"回退旧版本继续服务"。
- 无法确定唯一可信历史（扫描失败/额外记录/证据 `UNKNOWN`/快照变化）→ `RECOVERY_REQUIRED`，不自动回退。

### 4.7 校验点
- 独立审查首先验证：`effective_min` 不在 §4.5 判据中；同版本判定用 `config_content_identity` 而非 `record_digest`（步骤 2.8）；E1–E6 六类情形逐条可判；输入阶段无目录枚举顺序依赖；双阶段快照阻断扫描期变更。

---

## 5. C7-B：Commit Point 与持久化原子性（最高优先级修订）

### 5.1 根因复盘

R3.2 §9.1 把 Commit Point 定义为"`commit record` 通过扫描验证，且持久性达承诺等级，且 `served_watermark` 的推进与该提交**在同一原子/同等级持久边界内完成**"。这是理想化原子条件：未指明由何种实际存储机制提供该边界。若 commit record 与 served_watermark 是两个独立文件，则"同一原子边界"在 Windows 本地文件机制下**不存在**（§5.4），属把实现困难推给 TODO。本轮必须选定一个具体存储机制。

### 5.2 存储方案比较（B1，五方案）

| 方案 | 机制 | 能提供 | 不能提供 / 代价 |
|---|---|---|---|
| ① 单一事务数据库 | commit 与 served 作为同一 SQLite 事务两行更新，原子性由事务日志（WAL/rollback journal）保证 | 进程崩溃内原子；`synchronous=FULL`+FUA 后可达 OS 崩溃级（需实测） | "事务提交成功"≠掉电持久（需 `synchronous`/FUA/目录项实测）；DB 文件整体回滚不可检测；引入 DB 部署依赖 |
| ② 单一 append-only journal，**单条记录承载 commit 与 served 授权** | 把 served 授权字段嵌入同一条 commit record；二者同记录、同一次 append + flush | 进程崩溃内天然原子（记录级）；恢复扫描读单条记录即得二者；无跨文件同步问题 | OS 崩溃/掉电仍依赖 flush 语义（§5.4）；记录整体丢失/快照回滚本机不可检测 |
| ③ 双文件更新 + 恢复协议 | commit 文件与 watermark 文件分两次写，用状态标记 + 恢复协议处理中间态 | 可用恢复协议收敛部分中间态 | **不是天然原子**；每个写序都有崩溃中间态；恢复协议本身须再证明；复杂度高 |
| ④ 外部单调见证 | 见证服务持有单调计数，commit 与 served 均向见证确认 | 可覆盖快照/管理员回滚（取决于见证可信度与可用性） | 见证失陷/不可用、网络分区时不可用；新信任主体；当前 `DEPLOY-UNKNOWN` |
| ⑤ 限定故障模型的本地文件 | 只承诺进程崩溃，OS 崩溃/掉电/快照一律 fail closed | 诚实边界内的不可回退 | 可用性下降；超出模型场景 `NOT_ESTABLISHED` |

### 5.3 主方案选定（B2）

**选定：方案②（单一 append-only journal，单条 commit record 同时承载 commit 证据与 served 授权）+ 方案⑤的诚实故障边界。**

选择理由：方案②是本环境下**唯一**让 commit 与 served 落在同一条记录、同一次写入的机制，无需假设跨文件原子（方案③的弱点）或数据库掉电语义（方案①需实测），也无需外部服务（方案④当前 `DEPLOY-UNKNOWN`）。它把 R3.2 的"理想原子条件"落到一个具体存储对象：**一条记录 = commit 单元 = served 单元**。

具体定义：
- **Commit Record 存储位置**：`commit_dir` 下 append-only journal 文件（记为 `COMMIT.LOG`），每条记录为一行 canonical JSON + 换行 + `flush`。格式与 §4 一致。
- **served 授权存储位置**：**不再独立文件**，嵌入同一条 commit record 的 `served_authorization` 字段（含 `activation_id`、`config_version`、`joint_decision_digest`、`durability_level`、`first_side_effect_guard`），由激活主体签名覆盖。
- **同事务性**：二者在**同一条记录的同一次 append** 中写入，记录级原子（读者读到完整记录或读不到）；不存在"commit 写入成功但 served 未更新"的中间态（该中间态在方案②下被消除，见 §5.6 场景 3）。
- **Commit Point 精确定义**：`COMMIT.LOG` 中该条记录完成 append + flush 达到承诺等级，且通过 §4 扫描验证（含 `served_authorization` 签名有效、与内存待激活上下文一致）。**Commit Point 之前禁止任何对外副作用**。
- **服务准入时机**：Commit Point 完成后，双端进入 `ACTIVATING`，双端 `LOCAL_CONFIG_VALID ∧ LOCAL_ACTIVE ∧ JOINT_DECISION_EFFECTIVE` 后，§11 门控才允许首次对外服务与首次副作用（§5.5）。
- **进程崩溃前后恢复**：进程崩溃（P0）后磁盘记录完整，§4 扫描前缀必含已提交记录，`current_commit` 即最新已提交版本，不会回退。
- **重复提交幂等**：若最后一条记录 `activation_id` 相同且 `record_digest` 相同 → 幂等成功；`activation_id` 相同但 `record_digest` 不同 → `RECOVERY_REQUIRED("ACTIVATION_ID_REUSE")`（§4.3 E4）。
- **证据损坏/缺失/不一致**：记录自校验失败（`RECORD_DIGEST_MISMATCH`）或 `commit_evidence_result != VALID` 或 served 授权签名无效 → `RECOVERY_REQUIRED`，不回退。

> **诚实边界**：方案②只在承诺的进程崩溃模型内保证"不回退"。OS 崩溃/断电/快照/管理员回滚若导致记录整体丢失，本机**无法**知道"曾服务更高版本"，此时若前缀止于 v1 会错误地以 v1 继续服务——这是 `NOT_ESTABLISHED` 场景（§5.4、§10 T4/T7）。要覆盖必须升级到方案④（外部见证），当前 `DEPLOY-UNKNOWN`。**注意**：这与 R3.2 的"水印独立存活可检出"不同——方案②把水印合并进记录，故"水印存活而记录丢失"在 P0 内不会出现；若出现异常（损坏残留），统一由记录自校验失败 fail closed。

### 5.4 持久性等级 P0–P4（B3，采用任务包新编号）

> **编号变更提示**：R3.2 §9.3 的 P0–P4 编号与本表**不同**（R3.2 的 P3=整机快照、P4=恶意管理员；本表 P3=快照/管理员回滚合并、P4=见证失陷/不可用）。以本表为准；差异见 §11。

| 等级 | 假设 | 可保证 | 不保证 | 检测能力 | 恢复策略 | 是否允许继续服务 |
|---|---|---|---|---|---|---|
| **P0 进程崩溃** | OS 正常，磁盘页缓存保留；进程异常终止 | 已 append+flush 的记录存在；记录级原子；§4 扫描可重建 | 内存未落盘状态 | §4 扫描 + 前序链 + 摘要自洽 | 从 `COMMIT.LOG` 重建，取 `current_commit` | **允许**（门控通过后） |
| **P1 OS 崩溃/正常重启** | 磁盘固件缓存保留，目录项语义依赖 OS | 若 `FlushFileBuffers(file)` 成功，记录内容预期保留（语义 `UNKNOWN`，未实测） | 目录项持久化、未 flush 的写入 | 重启后 §4 扫描；若记录缺失但无"曾服务"证据 → 本机不可区分 | 扫描一致则服务；不一致 `RECOVERY_REQUIRED` | 条件允许（P1 语义 `UNKNOWN`，不声称保证） |
| **P2 突然断电** | 固件/控制器写缓存可能丢失 | 仅当FUA/强制刷+目录项落盘+电源故障实测通过（本轮 `UNKNOWN`） | 一般本地文件写入的掉电持久性 | 本机无法证明 | 不承诺；不声称抗断电 | **不允许作为承诺**（`NOT_ESTABLISHED`） |
| **P3 存储快照回滚 / 管理员回滚** | 攻击者可恢复整机快照或回滚文件 | 本机无保证（`SRC`：`journal.py:36-43` 明确不证明抗回滚） | 已提交版本不可回退 | 水印合并后本机无独立痕迹；不可检测（`UNKNOWN`） | 须外部见证（方案④）或带外核对 | **不允许作为承诺**（`NOT_ESTABLISHED`） |
| **P4 外部见证失陷 / 不可用** | 采用方案④时 | 见证可信时可在 P3 场景检出回滚 | 见证本身失陷、网络分区时不可用 | 见证计数/签名可部分检出 | 切换备用见证/停机；`UNKNOWN`（未实现） | 见证不可用时 fail closed |

**API 成功 ≠ 持久性**（`UNKNOWN`）：文件写入进入页缓存不保证掉电存在；`flush` 不保证磁盘/控制器缓存落盘；rename/原子替换仅可见性原子；SQLite commit 仅数据库一致性。以上均不得表述为掉电保证。

### 5.5 首次副作用准入严格时序（B4）

事件先后（严格）：

```
① 配置提交：写完整 commit record（含 served_authorization）达承诺等级 → Commit Point
② 配置激活：双端应用 commit 指向的配置，LOCAL_ACTIVE
③ 首次对外服务：§11 双端门控通过（JOINT_DECISION_EFFECTIVE 等）
④ 首次业务副作用（E1）：仅在 ①②③ 全部完成后
⑤ 副作用幂等记录：写入 side_effect_journal（operation_id → RESULT），属 §15 幂等载体，与 commit record 分离
```

- `served_authorization` 在 ① 随记录写入（副作用之前），语义为"此版本已授权服务"，是 ④ 的前置条件。
- ⑤ 的幂等记录用于恢复后不重放（P6），与 `served_authorization` 是不同对象，不得混淆。
- **核心保证**：在承诺模型内，一旦 ④ 发生，① 的记录必已持久化；恢复时该记录必在 §4 前缀中。若系统允许新版本产生不可逆副作用，之后恢复**不得**仅因本地记录缺失就回退旧版本继续服务——P0 内记录不会缺失；超出 P0 的缺失场景 `NOT_ESTABLISHED` 且 fail closed（§5.4），升级方案④才可覆盖。
- 状态不确定（记录校验失败/证据 `UNKNOWN`/快照变化/授权签名无效）→ `RECOVERY_REQUIRED`，不放行。

### 5.6 故障矩阵（B5，12 场景逐项推演）

| # | 故障位置 | 持久化状态 | 恢复结果（非笼统 fail closed） | 是否允许服务 |
|---|---|---|---|---|
| 1 | commit 写入前崩溃 | 旧记录完整；新版本仅内存 | §4 前缀止于旧版本，水印授权为旧版本，`current_commit`=旧 | 按旧版本门控判断 |
| 2 | commit 写入过程中崩溃 | 部分写入记录（digest 不自洽或无换行） | 解析/摘要失败 → `PARSE_FAIL`/`RECORD_DIGEST_MISMATCH` → `RECOVERY_REQUIRED` | 否 |
| 3 | commit 写入后、served 更新前崩溃 | **方案②下不存在此中间态**（served 在同一条记录）；若强拆为两记录则等同场景 2 | 记录级原子：要么整条有效（含 served 授权），要么无效 → `RECOVERY_REQUIRED` | 有效则按新版本；否则否 |
| 4 | served 授权生效后、服务激活前崩溃 | 记录完整含授权；双端未 ACTIVE | §4 前缀含新记录，`current_commit`=新；但 §11 门控因对端未 ACTIVE 拒绝 | 门控拒绝，协调恢复 |
| 5 | 服务激活后、首次副作用前崩溃 | 记录完整；无副作用幂等记录 | §4 前缀含新记录；门控需重新满足（决定文档有效期/双端 ACTIVE） | 门控通过后允许 |
| 6 | 首次副作用后崩溃 | 记录完整；幂等记录可能未写 | §4 前缀含新记录；§15 幂等检查：已执行 → 不重放（T11） | 不重放；按幂等返回或 `RECOVERY_REQUIRED` |
| 7 | commit 与 served "不一致"（方案②降维） | 同一条记录内字段冲突 → 记录自校验失败 | `RECORD_DIGEST_MISMATCH`/`SERVED_AUTH_MISMATCH` → `RECOVERY_REQUIRED` | 否 |
| 8 | 数据库事务回滚（方案①；方案②为 append 未完成） | 事务未提交 / append 未落盘 | 记录不存在 → 前缀止于旧版本；无副作用则按旧版本 | 无副作用则按旧；有副作用记录则 `RECOVERY_REQUIRED` |
| 9 | 日志截断（部分记录被截） | 尾部记录不完整 | 尾部完整性 `TRAILING_RECORDS_AFTER_TRUNCATION` 或 `PARSE_FAIL` → `RECOVERY_REQUIRED` | 否 |
| 10 | 存储快照回滚 | 整机回到旧状态，新记录与授权痕迹一并消失 | 本机前缀止于旧版本，**不可检测曾服务新版本**（`UNKNOWN`）；须方案④见证计数检出 | P3 `NOT_ESTABLISHED`；无见证则错误按旧版本，属声明边界外 |
| 11 | 外部见证不可用（方案④） | 见证 ack 缺失 | `commit_evidence_result=UNKNOWN` → `RECOVERY_REQUIRED` | 否（fail closed） |
| 12 | 外部见证与本地记录冲突（方案④） | 见证计数 > 本地最高序号 | 检出回滚 → `RECOVERY_REQUIRED`，不回退 | 否 |

> 场景 10 是本机方案的固有缺口，必须诚实声明；它不是"已解决"而是"需外部见证且当前未部署"。独立审查应重点核对场景 3/7/10 的降维与边界表述。

---

## 6. C8：P3 / P3′ 严格区分与独立推演

### 6.1 性质区分（C1）

| 性质 | 精确表述 | 状态 | 约束 |
|---|---|---|---|
| **P3（原始）** | 任一端**此刻**非 ACTIVE 或两端决定不一致，系统即不放行业务服务（强实时语义） | **`NOT_ESTABLISHED`** | 原义保留，不降低定义；异步分区 + 非原子跨进程切换下无法证明"此刻" |
| **P3′（弱化）** | 系统只在存在未过期共同激活决定、且双端加载摘要与决定一致时放行；对端状态最多陈旧 TTL | `ESTABLISHED_UNDER_ASSUMPTIONS` | **`P3′ != P3`**；不得因 P3′ 成立而改写 P3 状态 |

**硬约束**：P3′ 的租约协议可实现，不等于 P3 成立；不得通过降低 P3 定义换取"通过"。

### 6.2 P3′ 十场景独立推演（C2）

| # | 场景 | 最大陈旧窗口 | 检测机制 | 停服时机 | 恢复条件 |
|---|---|---|---|---|---|
| 1 | Executor 租约期间崩溃 | ≤ TTL | 本端门控无法直接感知对端崩溃；下一次决定刷新失败 | TTL 到期 `JOINT_DECISION_EFFECTIVE=false` | 对端恢复 + 重新共同决定 |
| 2 | Service 租约期间崩溃 | ≤ TTL | 同上（对端视角） | TTL 到期 | 同上 |
| 3 | 网络分区 | ≤ TTL | 决定无法刷新；TTL 计时到期 | 到期即拒新请求 | 通信恢复 + 重签决定 |
| 4 | 租约过期 | 0（过期即无效） | 本端单调时钟 TTL | 每个请求入口重算门控，过期即拒 | 获取新决定 |
| 5 | 时钟跳变（墙上时钟） | 不影响（墙上时钟不作新鲜性依据） | TTL 用本端单调时钟 | —— | —— |
| 6 | 单调时钟重启或不可用 | 重启后窗口未定义 | 进程重启后 TTL 重置 | 无法判定 TTL → fail closed | 重启后重新获取决定文档；时钟不可用则拒绝 |
| 7 | 决定者密钥泄漏 | 无界（泄漏期间签发可被伪造） | 带外发现 + `REVOKED` | 撤销即刻失效 | 重签决定 + 评估窗口证据（`UNKNOWN`） |
| 8 | 双端配置摘要不一致 | ≤ TTL | 决定文档双摘要比对失败 | `ACTIVATION_VALID=false` 即拒 | 重新部署一致配置 |
| 9 | 已接收请求尚未完成时租约失效 | 在途请求按幂等收尾 | 入口重算门控拒新请求；在途按 §15 幂等 | 新请求立即拒；在途不产生第二副作用 | 幂等收尾后重新门控 |
| 10 | 副作用已发生但 Receipt 未写入 | 无界（Receipt 丢失） | §15 幂等检查 `operation_id` 已执行 | 不重放；进入 `RECOVERY_REQUIRED` | 带外核对补偿；禁止自动重试 |

### 6.3 P3′ 边界诚实化

- P3′ 承认"最多陈旧 TTL"；**租约有效 ≠ 对端此刻 ACTIVE**（场景 1/2/3 在窗口内仍可能在无对端 ACTIVE 的情况下放行，这是 P3 未建立、P3′ 已接受的差异）。
- 墙上时钟不可信，仅日志；本端单调时钟作 TTL 计时（`ARCH`），进程重启后失效需重取决定；跨机时钟比较 `UNKNOWN`。
- 决定者密钥泄漏场景 7 使 P3′ 前提破坏，窗口证据 `UNKNOWN`，不得声称可控。
- 停车/恢复策略均以 §11 双端门控 + §15 幂等为载体，实现 `TODO`。

### 6.4 裁决（C3）

- **P3：`NOT_ESTABLISHED`**（原义保留，不降低标准）。
- **P3′：`ESTABLISHED_UNDER_ASSUMPTIONS`**——前提：决定者可信、通道密钥未失陷、TTL 及时刷新、本端单调时钟可靠（场景 6 重启后重取）。任一前提不成立（尤其场景 7 密钥泄漏）→ 回到 `UNKNOWN`/`NOT_ESTABLISHED`。
- 本阶段**不**因实现租约协议而宣布 P3 成立，也**不**把 P3′ 冒充 P3。

---

## 7. C9：Windows ACL 证据边界固化

### 7.1 保留 R3.2 的正确修订

- R1-r（Read 肯定性）：`must_read_sids` 存在 allow 掩码**覆盖 `READ_BITS`**；write-only ADMIN 永不满足 R1-r（保留 R3.1 §19.2 裁决，`ARCH`；对照 `dacl_problems` 规则 1 旧语义 `SRC`）。
- Windows AccessCheck 按**ACE 顺序求值 + RemainingAccess 位清除**；R3.1 §19.4 "DENY 全局优先 = AccessCheck"已废弃（依据 R3.2 §13.2 已查阅的 Microsoft 官方资料：MS-DTYP 2.5.3.2、How AccessCheck Works、Order of ACEs in a DACL；本轮沿用该已核实引用，未重新联网核查）。

### 7.2 `DaclView` 不保序的影响清单（任务包 D 要求）

**事实**（`SRC`，`journal_fileacl.py:149-163`、`read_dacl`）：`allow`/`deny` 是按 SID 的 OR 掩码；逐 ACE 合并；明确不保留 ACE 顺序；丢弃 owner；不检查 `PROTECTED_DACL`。

**因此，以下 L1 结论不能从现有源码推出**（标 `UNKNOWN`/`TODO`）：
1. DACL 是否 canonical ordering（显式 DENY 先于 ALLOW、继承在后）——需要原始 ACE 顺序；
2. DENY 按序求值是否等价于 AccessCheck——需要顺序；
3. 继承 ACE 的顺序与层级——需要顺序 + inheritance flags；
4. owner 隐式 `READ_CONTROL`/`WRITE_DAC`——`read_dacl` 丢弃 owner；
5. `PROTECTED_DACL` 是否存在——`read_dacl` 不检查；
6. NULL DACL 的真实 AccessCheck 语义——现源码仅把 NULL 映射为 `Everyone:GENERIC_ALL` 供 allowlist 拒绝，是**策略拒绝**而非语义等价。

**可推出项**（`ARCH`/`TEST`，断言存在但本轮无 `TEST-RUN`）：主体 allowlist、forbidden read/write、unparsed ACE 失败、service SID 非零 allow——这些不依赖 ACE 顺序。

### 7.3 canonical ACE ordering 检查所需输入（`TODO`）

要验证 canonical ordering，需要扩展 `DaclView` 或新增有序视图，至少提供：`有序 ACE 列表（AceType, SID, Mask, ACE flags, InheritanceFlags）` + `owner SID` + `PROTECTED_DACL 标志` + `父目录 DACL 链` + `reparse point 标志`。当前无此输入，故 L1 canonical 检查 `UNKNOWN`。

### 7.4 四类证据区分（任务包 D 要求）

| 证据层 | 内容 | 与源码关系 | 状态 |
|---|---|---|---|
| 形状检查（L1-a） | 主体 allowlist、forbidden、unparsed、非零 allow | 现有 `dacl_problems` 可支撑（`SRC`+`TEST`） | `ARCH`/`TEST` |
| 有效权限模型计算（L1-b） | 按 MS-DTYP 的 RemainingAccess 按序求值 | 需顺序保持视图；当前无 | `UNKNOWN`/`TODO` |
| 真实 Windows AccessCheck（L2） | 调 `AccessCheck` API，给定 token 与 DACL | 本轮未调用；无 `TEST-RUN` | `UNKNOWN` |
| 真实 OS 账户与文件系统测试（L3） | 双账户 token 实际读/写/拒绝 | 本轮未运行 | `UNKNOWN` |

**硬约束**：形状检查通过 ≠ 有效权限计算通过 ≠ 真实 AccessCheck 通过 ≠ 真实账户可访问。不得把 L1-a 通过描述为 L2/L3 通过。

### 7.5 逐项边界表（任务包 D 要求）

| 项 | 策略与边界 | 证据 |
|---|---|---|
| NULL DACL | OS 语义授予所有访问；本规范形状检查视作 `Everyone:GENERIC_ALL` → fail closed（策略拒绝，非语义等价） | L1-a/L2 |
| Empty DACL | 无 allow ACE → R1-r 失败 → fail closed（owner 隐式仅对 owner 成立，当前源码丢弃 owner） | L1-a |
| Owner | owner 隐式 `READ_CONTROL`/`WRITE_DAC`（DACL 无 owner ACE 时）；要求 owner ∈ {ADMIN, Administrators, SYSTEM}；当前不可判定 | `UNKNOWN`/`TODO` |
| ACE 顺序 | canonical ordering 检查需顺序保持视图；当前不可判定 | `UNKNOWN`/`TODO` |
| 继承 ACE | 要求 PROTECTED；非 PROTECTED 视继承风险 fail closed；继承顺序按层级 | `UNKNOWN` |
| Protected DACL | 文件与父目录均须 PROTECTED；当前 `read_dacl` 不检查 | `UNKNOWN`/`TODO` |
| 父目录 / `DELETE_CHILD` | 校验父目录链 traverse；Executor 不得持父目录 `DELETE_CHILD` | `UNKNOWN` |
| Reparse Point | 拒绝；realpath 与配置路径比对（当前无 realpath 校验，`SRC`/`TODO`） | `TODO` |
| `WRITE_DAC` / `WRITE_OWNER` | Executor/其他 Executor/Service 不得持有；仅 ADMIN/TCB；注意 owner 隐式与 `SeTakeOwnershipPrivilege` | L1-a/`UNKNOWN` |
| 文件替换 / 目录替换 | Executor 无 Write/DELETE/WRITE_DAC/WRITE_OWNER；父目录无 `DELETE_CHILD`；拒绝 reparse | `UNKNOWN` |
| SYSTEM / Administrators | TCB，FullControl（平台能力边界，代码层不可防）；不得充当 `service_sid` 或部署主体 | 策略 |

本轮未运行 Windows 多账户测试；L2/L3 全部 `UNKNOWN`，不得把 ACL 保证写成已验证。

---

## 8. C10：信任根三层 Schema（完整修订）

### 8.1 根因与三层原则

R3.2 §5.1 称"信任根不存放可变运行时状态"，但 §5.2 把 `sequence`、`activation_id`、`epoch`、`revocation_epoch` 等动态字段放入同一 Schema，自相矛盾。R3.2.1 按**稳定性**拆三层：

| 层 | 名称 | 稳定性 | 写入者 | 存放内容 |
|---|---|---|---|---|
| E1 | Trust Root（信任根） | 稳定；仅完整重部署/锚更换时变 | ADMIN 带外 | 稳定信任锚 |
| E2 | Activation State（激活状态） | 动态；随每次激活变 | 决定者 / 激活主体 | 本次激活的运行时状态 |
| E3 | Commit/Witness State（提交/见证状态） | 动态；随提交/见证变 | 激活主体 / 见证服务 | 提交与见证状态 |

### 8.2 E1 Trust Root（稳定信任锚）

| 字段 | 类型 | 权威来源 | 说明 |
|---|---|---|---|
| `schema` | string | 规范 | 协议版本消歧 |
| `deployment_id` | string | ADMIN 带外 | 部署实例标识；完整重部署才更换 |
| `root_key_digest` / `root_cert_digest` | sha256 digest | ADMIN 带外 | 初始信任公钥/根证书摘要（验证签名链的起点） |
| `min_base` | integer | ADMIN 带外（单调只升） | 独立初始版本下界（§4 消除循环的关键，不依赖 commit） |
| `witness_identity` | string \| ABSENT | ADMIN 带外 | 外部见证身份（如采用方案④）；否则 ABSENT |
| `algorithm_suite` | string | 规范 | 算法套件标识（hash/签名/序列化） |

> E1 **仅**稳定锚；不含 `sequence`/`activation_id`/`epoch`/`expiry`/`revocation_epoch`（这些移入 E2）。R3.2 的"18 字段"不再沿用。

### 8.3 E2 Activation State（动态激活状态）

| 字段 | 类型 | 权威来源 | 说明 |
|---|---|---|---|
| `activation_id` | integer/string | 激活主体 | 单次激活标识；deployment 内严格单调不复用 |
| `epoch` | integer | 决定者 | 激活纪元 |
| `sequence` | integer | Commit Record | 严格提交序号 |
| `service_config_digest` | sha256 digest | 清单 | Service 实际配置摘要 |
| `executor_config_digest` | sha256 digest | 清单 | Executor 实际配置摘要 |
| `manifest_digest` | sha256 digest | 清单 | 清单摘要（含配置内容绑定） |
| `decided_by` | string | 决定文档 | 激活决定主体身份（对应 §8.6 类型 #9） |
| `key_id` | string | ADMIN 分配 | 签名密钥索引（声明不授权） |
| `not_before` | timestamp | 决定者 | 决定生效时间 |
| `expiry` | timestamp | 决定者 | 决定失效时间（TTL 基准，§6） |
| `revocation_epoch` | integer | ADMIN/决定者 | 撤销起点纪元 |

### 8.4 E3 Commit/Witness State（提交/见证状态）

| 字段 | 类型 | 权威来源 | 说明 |
|---|---|---|---|
| `commit_record_digest` | sha256 digest | Commit Record | 当前提交记录摘要（§4 `record_digest`） |
| `served_authorization` | object | Commit Record（签名覆盖） | 本次服务授权（§5.3，含 activation_id/config_version/durability/guard） |
| `external_witness_id` | string \| ABSENT | 见证服务 | 外部见证标识（如采用） |
| `witness_counter` | integer \| ABSENT | 见证服务 | 见证单调计数值 |
| `witness_receipt` | bytes \| ABSENT | 见证服务 | 见证回执（签名） |
| `commit_state` | enum | 激活主体 | `PREPARED`/`COMMIT_PENDING`/`COMMITTED`/`ACTIVATING`/`ACTIVE`/`RECOVERY_REQUIRED` |

> 字段均为协议候选，已按实际用途逐一解释；`served_watermark`（R3.2 独立对象）在 R3.2.1 中由 E3 的 `served_authorization` 承担并合并进 commit record（§5.3），不再作为独立存储对象。

### 8.5 重新统计字段数量（E4 要求）

| 层 | 字段数 | 小计 |
|---|---|---|
| E1 Trust Root | schema, deployment_id, root_key_digest/root_cert_digest, min_base, witness_identity, algorithm_suite | 6 |
| E2 Activation State | activation_id, epoch, sequence, service_config_digest, executor_config_digest, manifest_digest, decided_by, key_id, not_before, expiry, revocation_epoch | 11 |
| E3 Commit/Witness State | commit_record_digest, served_authorization, external_witness_id, witness_counter, witness_receipt, commit_state | 6 |
| **合计** | | **23** |

> R3.2 的"18 字段"统计**不再有效**；R3.2.1 为三层 23 字段。字段数按"字段族"计数（如 `root_key_digest/root_cert_digest` 为一族、`not_before/expiry` 在 E2 拆为两字段）。

### 8.6 逐字段验收矩阵（E4 要求）

缩写：`可变`=是否可变；`写入`=谁可写入；`验证`=谁负责验证；`生命`=生命周期；`摘要`=是否参与摘要；`签名`=是否参与签名；`扫描`=是否参与 §4 恢复扫描。

| 层 | 字段 | 类型 | 可变 | 写入 | 验证 | 生命 | 摘要 | 签名 | 扫描 |
|---|---|---|---|---|---|---|---|---|---|
| E1 | `schema` | string | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 否 |
| E1 | `deployment_id` | string | 否 | ADMIN | 双端比对 | 重部署 | 是 | ADMIN 带外 | 是（§4 步骤 2.4） |
| E1 | `root_key_digest`/`root_cert_digest` | digest | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 是（验签前置） |
| E1 | `min_base` | integer | 否（只升） | ADMIN | 双端比对 | 重部署 | 是 | ADMIN 带外 | 是（§4 步骤 2.7 下界） |
| E1 | `witness_identity` | string\|ABSENT | 否 | ADMIN | 双端加载器 | 重部署 | 否 | ADMIN 带外 | 条件（方案④） |
| E1 | `algorithm_suite` | string | 否 | ADMIN | 双端加载器 | 重部署 | 是 | ADMIN 带外 | 否 |
| E2 | `activation_id` | int/string | 是 | 激活主体 | 双端 | 单次激活 | 是 | `decided_by`/激活主体 | 是（§4 步骤 2.6） |
| E2 | `epoch` | integer | 是 | 决定者 | 双端 | 单次激活 | 是 | `decided_by` | 是（重放判定） |
| E2 | `sequence` | integer | 是 | 激活主体 | 双端 | 单次提交 | 是 | 激活主体 | 是（§4 步骤 2.1） |
| E2 | `service_config_digest` | digest | 是 | 清单 | Service 加载器 | 单次激活 | 是 | 清单签名 | 是（§4 步骤 2.8） |
| E2 | `executor_config_digest` | digest | 是 | 清单 | Executor 加载器 | 单次激活 | 是 | 清单签名 | 是（§4 步骤 2.8） |
| E2 | `manifest_digest` | digest | 是 | 清单 | 双端 | 单次激活 | 是 | 清单签名 | 是（§4 步骤 2.8） |
| E2 | `decided_by` | string | 否（重部署变） | 决定文档 | 双端 | 决定 | 是 | `decided_by` | 是（验签） |
| E2 | `key_id` | string | 是（轮换） | ADMIN 分配 | 双端按 id 取公钥 | 密钥周期 | 否 | 按 id 验签 | 条件（fail closed） |
| E2 | `not_before` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（§6 门控） |
| E2 | `expiry` | timestamp | 是 | 决定者 | 双端 | 决定 | 是 | `decided_by` | 是（§4 阶段 6 / §6） |
| E2 | `revocation_epoch` | integer | 是 | ADMIN/决定者 | 双端 | 撤销起点 | 是 | ADMIN/决定者 | 是（§4 阶段 6） |
| E3 | `commit_record_digest` | digest | 是 | Commit Record | 双端 | 单次提交 | 是（链摘要） | 激活主体 | 是（§4 前序链） |
| E3 | `served_authorization` | object | 是 | 激活主体 | 双端 | 单次提交 | 是（记录内） | 激活主体 | 是（§4 步骤 2.10） |
| E3 | `external_witness_id` | string\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（方案④） |
| E3 | `witness_counter` | integer\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（方案④/矩阵 12） |
| E3 | `witness_receipt` | bytes\|ABSENT | 是 | 见证服务 | 双端 | 单次提交 | 否 | 见证服务 | 条件（方案④） |
| E3 | `commit_state` | enum | 是 | 激活主体 | 双端 | 单次提交 | 是（记录内） | 激活主体 | 是（状态判定） |

> 说明：`写入`/`验证` 主体为协议设计（`ARCH`），生产装配当前 `PRODUCTION_WIRING_ABSENT`（`SRC`），实际保护 `DEPLOY-UNKNOWN`。E1 字段由 ADMIN 带外安装、不参与运行期签名验签（列"ADMIN 带外"表示其完整性是外部信任前提）；E2 决定文档字段由 `decided_by` 签、commit 关联字段由激活主体签；E3 见证字段由见证服务签（如采用）。

**主体清单**（沿用 R3.2 §14.1，13 类，不重复展开）：普通业务 Agent、Service 进程身份、Executor 进程身份、Service 配置管理员、Executor 配置管理员、独立部署 ADMIN、Service 通道密钥持有者、Executor 通道密钥持有者、共同激活决定者、外部见证/TPM 主体、Windows SYSTEM、Windows Administrators、ADMIN 签名密钥持有者。分离要点：ADMIN 部署签名主体 ≠ Windows Administrators；Service 进程 ≠ SYSTEM；通道密钥持有者 ≠ 决定者。

**失陷矩阵**（沿用 R3.2 §14.3，13 类，不重复展开）：Service/Executor 进程失陷、通道密钥失陷、ADMIN 签名密钥失陷、Windows Administrators 失陷、SYSTEM 失陷、见证服务失陷、TPM 不可用、网络分区、时钟回拨、配置文件回滚、Commit Record 回滚。边界重申：SYSTEM/Administrators/ADMIN 签名密钥/见证服务失陷下本机软件无法维持来源真实性/新鲜性，不宣称可防；不把方案②等同硬件/远程单调状态。

---

## 9. P1–P6 与安全性质总表（任务包 §9 要求）

| 性质 | 精确定义 | 依赖假设 | 当前证据 | 状态 |
|---|---|---|---|---|
| **P1** | 已提交配置版本不可回退：一旦某版本过 Commit Point，任何恢复不得使系统回到更低 `config_version` 并对外服务 | 信任根 `min_base` 独立未回滚；§4 扫描正确；承诺持久等级覆盖所考虑故障；方案②单记录承载 | `ARCH` / `UNKNOWN`（掉电/快照/管理员回滚） | **承诺模型（P0 进程崩溃）内 `ESTABLISHED`；P1+ 场景 `NOT_ESTABLISHED`** |
| **P2** | 每个实际使用的配置实例绑定同一共同激活决定 | 不可变快照（R3.2 §10.5）；决定文档双向绑定；验签正确；双端摘要一致 | `ARCH`（实现 `TODO`） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**（决定者可信、验签正确）；非形式化证明 |
| **P3** | 单边 ACTIVE 不放行系统业务服务（原始强实时语义） | 需实时获知对端此刻状态；异步分区 + 非原子跨进程切换下无法保证 | `ARCH`（无实测） | **`NOT_ESTABLISHED`**（原义保留，不降低标准；不因 P3′ 成立而改写） |
| **P3′** | 有效共同租约内允许服务：对端状态最多陈旧 TTL | 决定者可信、通道密钥未失陷、TTL 及时刷新、本端单调时钟可靠 | `ARCH`（实现 `TODO`） | **`ESTABLISHED_UNDER_ASSUMPTIONS`**；密钥泄漏/时钟不可用时回 `UNKNOWN`/`NOT_ESTABLISHED`；**`P3′ != P3`** |
| **P4** | 激活决定不可重放：旧 `activation_id`/决定不能被再次提交或激活 | 严格序号 + 前序摘要链 + 签名覆盖 + 单调 epoch/sequence；§4.3 E4 激活 id 复用检出 | `ARCH` | **协议层 `ESTABLISHED`**；整机回滚场景 `UNKNOWN` |
| **P5** | 未知密钥、未知版本 fail closed | 信任根 key 状态机正确；加载器实现 fail closed；§4.5 步骤 2.4/2.5/2.7 | `ARCH`（当前源码无信任根/清单，`SRC`；实现 `TODO`） | **协议层 `ESTABLISHED`；实现 `TODO`** |
| **P6** | 恢复不会重放历史业务请求 | 幂等键/RESULT 映射（§15）；`served_authorization` 一致性；不重放 Journal | `ARCH` / `TODO`（现有源码无幂等机制，`SRC`） | **协议层 `ESTABLISHED_UNDER_ASSUMPTIONS`；实现层 `NOT_ESTABLISHED`** |

**不得包装项**：P1 的 P1+场景、P3 全体、P6 实现层均为 `NOT_ESTABLISHED`；P3′ 不冒充 P3；以上状态不得写成实际测试通过或形式化证明。

---

## 10. 故障时序（任务包 §10 要求，完整九要素）

每个时序含：初始状态、事件顺序、故障位置、持久化状态、恢复扫描结果、Service 行为、Executor 行为、业务副作用是否允许、最终状态。

### T1 commit 写入前崩溃
- **初始状态**：`COMMITTED@v1`，ACTIVE，水印授权 v1。
- **事件顺序**：ADMIN 部署 v2 STAGED → 双端 VERIFY 中 → 进程崩溃。
- **故障位置**：VERIFY 阶段。
- **持久化状态**：v1 记录完整；v2 仅 STAGED，无 commit record。
- **恢复扫描结果**：§4 前缀止于 v1，`current_commit`=v1，SERVABLE@v1。
- **Service 行为**：门控通过，按 v1 服务。
- **Executor 行为**：按 v1 执行。
- **业务副作用**：允许（v1 语义内）。
- **最终状态**：ACTIVE@v1；v2 STAGED 可清理。

### T2 commit 写入过程中崩溃
- **初始状态**：`COMMITTED@v1`，水印 v1。
- **事件顺序**：v2 记录 append 部分写入（无换行/digest 不自洽）→ 崩溃。
- **故障位置**：append 中。
- **持久化状态**：部分记录（解析失败）。
- **恢复扫描结果**：§4 阶段 1 `PARSE_FAIL` 或步骤 2.3 `RECORD_DIGEST_MISMATCH` → `RECOVERY_REQUIRED`。
- **Service 行为**：拒绝。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，ADMIN 清理残留。

### T3 commit 写入后、served 更新前崩溃（方案②降维）
- **初始状态**：`COMMITTED@v1`。
- **事件顺序**：v2 记录 append + flush → 崩溃。
- **故障位置**：append/flush 边界。
- **持久化状态**：**方案②下 served 授权在同一条记录**，不存在"commit 完成但 served 未更新"中间态。
- **恢复扫描结果**：记录整条有效（含 served 授权）→ 前缀含 v2 → `current_commit`=v2；或整条无效 → `RECOVERY_REQUIRED`。
- **Service 行为**：有效则门控判断；无效则拒绝。
- **Executor 行为**：同左。
- **业务副作用**：仅在有效且门控通过时允许。
- **最终状态**：v2 有效或 `RECOVERY_REQUIRED`，**不回退**。

### T4 文件系统掉电回滚（服务过 v2 后记录丢失）
- **初始状态**：`COMMITTED@v2`，已服务 v2，副作用 E1 已发生。
- **事件顺序**：v2 产生 E1 → 掉电（P2）→ v2 记录因目录项未落盘丢失。
- **故障位置**：掉电（超出默认承诺模型）。
- **持久化状态**：方案②下记录与授权痕迹一并丢失 → 本机前缀止于 v1，无"曾服务 v2"证据。
- **恢复扫描结果**：本机不可检测曾服务 v2（`UNKNOWN`）；前缀止于 v1。
- **Service 行为**：本机按 v1 门控判断——**这是 P1 在 P2 场景 `NOT_ESTABLISHED` 的直接体现**；须方案④见证计数检出。
- **Executor 行为**：同左。
- **业务副作用**：E1 已存在；不得因回退 v1 产生重复/不一致副作用（本机无法保证，属声明边界外）。
- **最终状态**：承诺模型内不会出现；P2 场景 `NOT_ESTABLISHED`，须 A 路径（§5.4）。

### T5 双端激活期间一端崩溃（Service ACTIVE、Executor 未 ACTIVE）
- **初始状态**：双端 ACTIVE@v1。
- **事件顺序**：v2 提交完成，Service 应用 v2，Executor 应用在完成前崩溃。
- **故障位置**：Executor 应用阶段。
- **持久化状态**：v2 记录完整含授权；Service ACTIVE@v2；Executor ACTIVE@v1。
- **恢复扫描结果**：§4 前缀含 v2；Executor 本地实例 digest 仍 v1 → `LOCAL_CONFIG_VALID=false`。
- **Service 行为**：`JOINT_DECISION_EFFECTIVE=false`（双端 LOCAL_ACTIVE 不齐）→ 拒绝（修复 R3.1 单边放行）。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：协调恢复，Executor 向前应用 v2 → 双端 ACTIVE@v2。

### T6 Executor ACTIVE 后网络分区（租约过期）
- **初始状态**：双端 ACTIVE@v2，决定有效期剩余 Δt。
- **事件顺序**：Executor 应用 v2 后网络分区，Service 无法刷新决定。
- **故障位置**：网络分区。
- **持久化状态**：双端均有 v2 记录；决定文档存在但无法刷新。
- **恢复扫描结果**：前缀含 v2；决定在 Δt 内有效，之后 `JOINT_DECISION_EFFECTIVE=false`。
- **Service 行为**：Δt 内门控通过（`P3′`），但无法确认对端此刻 ACTIVE（P3 缺口）；Δt 后拒绝。
- **Executor 行为**：同左。
- **业务副作用**：Δt 内按 `P3′` 允许（**这是 P3 未建立的直接体现**）；Δt 后不允许。
- **最终状态**：分区持续 → fail closed；恢复通信 → 重新共同决定。

### T7 管理员配置回滚（删最高记录）
- **初始状态**：`COMMITTED@v2`，授权 v2。
- **事件顺序**：管理员删除 v2 记录（或用旧快照覆盖）。
- **故障位置**：commit 目录写权限。
- **持久化状态**：方案②下前缀止于 v1，授权痕迹与记录一并消失。
- **恢复扫描结果**：本机不可检测（`UNKNOWN`，管理员失陷边界）；若残留损坏记录 → `RECOVERY_REQUIRED`。
- **Service 行为**：可检测则拒绝；不可检测场景为声明边界外。
- **Executor 行为**：同左。
- **业务副作用**：可检测场景不允许；不可检测场景无本地保证。
- **最终状态**：`RECOVERY_REQUIRED` 或边界外 `UNKNOWN`；**不声明已阻止管理员**。

### T8 决定后替换 STAGED 配置（TOCTOU）
- **初始状态**：双端 READY@v2，决定待签发。
- **事件顺序**：READY 后、commit 前，攻击者替换 STAGED Executor 配置为 v2′。
- **故障位置**：READY → Commit Point 之间。
- **持久化状态**：STAGED v2′；清单摘要仍指向 v2。
- **恢复扫描结果**：决定签发前重算 STAGED digest ≠ 清单摘要 → `RECOVERY_REQUIRED`，不提交。
- **Service 行为**：拒绝。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，重部署一致配置。

### T9 通道密钥轮换期间崩溃
- **初始状态**：Service 通道密钥 k1 ACTIVE，k2 待启用。
- **事件顺序**：信任根加入 k2、决定用 k2 签发中崩溃。
- **故障位置**：轮换中。
- **持久化状态**：信任根含 k1（ACTIVE）与 k2（状态未知）；决定可能用 k1 或 k2 签发。
- **恢复扫描结果**：若决定签名 key 状态 `UNKNOWN/REVOKED` → `ACTIVATION_VALID=false` → `RECOVERY_REQUIRED`；若 k2 ACTIVE 且验签通过 → 继续。
- **Service 行为**：不确定则拒绝。
- **Executor 行为**：同左。
- **业务副作用**：仅验签通过时允许。
- **最终状态**：一致完成 k2 启用或 `RECOVERY_REQUIRED`，轮换须双阶段提交（R3.2 §14.2）。

### T10 历史业务请求恢复
- **初始状态**：Journal 含历史 Entry，双端 ACTIVE@v2。
- **事件顺序**：进程重启，Replay 读取历史 Entry。
- **故障位置**：恢复阶段。
- **持久化状态**：历史 Entry 完整（单一 `verify_key`，`SRC`）。
- **恢复扫描结果**：§4 只推进配置激活，不重放业务；Service 归属检查保留（`SRC`）。
- **Service 行为**：历史 Entry 只读验证，不触发新副作用。
- **Executor 行为**：不因历史 Entry 执行新请求。
- **业务副作用**：不允许（历史请求不得重放）。
- **最终状态**：ACTIVE@v2，历史证据保持（R-C 边界）。

### T11 已产生业务副作用但 Receipt 未持久化
- **初始状态**：请求 R1 在 v2 下已执行副作用 E1（如授权/INTENT）。
- **事件顺序**：E1 落地 → Receipt/RESULT 写盘前崩溃。
- **故障位置**：Receipt 持久化前。
- **持久化状态**：授权为 v2；幂等键可能已记录"已执行"（若实现）；RESULT 缺失。
- **恢复扫描结果**：§4 前缀含 v2；幂等检查发现 `operation_id` 已执行。
- **Service 行为**：不重放；返回既有 RESULT 或 `RECOVERY_REQUIRED`（§15）。
- **Executor 行为**：不重复执行。
- **业务副作用**：不得产生第二个 E1。
- **最终状态**：`RECOVERY_REQUIRED` 或带外核对后补偿；**禁止自动重试**（P6）。

### T12 未知密钥 / 未知版本
- **初始状态**：信任根 key_id = K1。
- **事件顺序**：清单用未知 key_id = K9 签名，配置版本低于 `min_base`。
- **故障位置**：VERIFY 阶段。
- **持久化状态**：v1 仍有效。
- **恢复扫描结果**：未知 key → fail closed（§8.2）；§4 步骤 2.5/2.7 拒绝。
- **Service 行为**：拒绝，不升级。
- **Executor 行为**：拒绝。
- **业务副作用**：不允许。
- **最终状态**：`RECOVERY_REQUIRED`，ADMIN 修正材料。

### 10.1 时序覆盖对照（任务包 §4.7 / §5.6 要求）

| 要求场景 | 覆盖时序 / 矩阵 |
|---|---|
| commit 写入前崩溃 | T1 / 矩阵 1 |
| commit 写入过程中崩溃 | T2 / 矩阵 2 |
| commit 写入后、served 更新前崩溃 | T3 / 矩阵 3（方案②降维） |
| served 更新后、服务激活前崩溃 | 矩阵 4 |
| 服务激活后、首次副作用前崩溃 | 矩阵 5 |
| 首次副作用后崩溃 | T11 / 矩阵 6 |
| commit 与 served 不一致 | 矩阵 7（降维为记录自校验失败） |
| 数据库事务回滚 | 矩阵 8 |
| 日志截断 | 矩阵 9 |
| 存储快照回滚 | T7 / 矩阵 10 |
| 外部见证不可用 | 矩阵 11 |
| 外部见证与本地记录冲突 | 矩阵 12 |
| 双端激活期间一端崩溃 | T5 |
| Service ACTIVE、Executor 未 ACTIVE | T5 |
| Executor ACTIVE 后网络分区 / 租约过期 | T6 |
| 时钟跳变 / 单调时钟不可用 | §6.2 场景 5/6 |
| 决定者密钥泄漏 | §6.2 场景 7 |
| 双端配置摘要不一致 | §6.2 场景 8 |
| 已接收请求未完成租约失效 | §6.2 场景 9 |
| 副作用已发生但 Receipt 未写入 | T11 / §6.2 场景 10 |
| 通道密钥轮换期间崩溃 | T9 |
| 历史业务请求恢复 | T10 |
| 未知密钥 / 未知版本 | T12 |

共 12 个完整九要素时序 + 12 场景故障矩阵 + §6.2 十场景覆盖。

---

## 11. R3.2 → R3.2.1 差异表（任务包 §10.11 要求）

| 维度 | R3.2 | R3.2.1 | 性质 |
|---|---|---|---|
| 同版本冲突判定 | `record_digest` 比较（§8.2 第 324–326 行） | `config_content_identity = (service, executor, manifest digest)` 比较（§4.2/§4.5 步骤 2.8） | C7-A 核心修复 |
| 扫描输入确定性 | 异常序号统一 `-1` 排序，依赖目录枚举顺序 | 全序键排序 + `UNPARSEABLE` 直接失败 + 双阶段稳定快照（§4.4） | C7-A 修复 |
| 恢复伪代码 | §8.2（含缺陷） | §4.5 完整替换版（含 E1–E6、去重、输入阶段检测） | C7-A 重写 |
| commit/served 原子边界 | 理想化"同一原子/同等级边界" | 主方案②单条记录承载 + 五方案比较（§5.2/§5.3） | C7-B 核心修复 |
| 持久性等级编号 | P0=进程崩溃, P1=OS, P2=断电, P3=快照, P4=管理员 | P0=进程崩溃, P1=OS, P2=断电, P3=快照/管理员回滚, P4=见证失陷/不可用（§5.4） | 编号变更（P3/P4 重定义） |
| served 对象 | 独立 `served_watermark` 文件 | 合并进 commit record 的 `served_authorization` 字段（§5.3） | 对象合并 |
| 故障矩阵 | 6 行（§9.5） | 12 场景逐项推演（§5.6） | 扩展 |
| P3′ 推演 | 七问 + TOCTOU（§12） | 十场景独立推演 + 陈旧窗口/检测/停服/恢复（§6.2–§6.3） | C8 固化 |
| ACL 证据 | L1/L2/L3 三层 | L1-a/L1-b/L2/L3 四类证据 + DaclView 不保序影响清单 + canonical 输入要求（§7.2–§7.4） | C9 固化 |
| 信任根 Schema | 18 字段单层混放 | 三层 E1/E2/E3 共 23 字段 + 逐字段验收（§8） | C10 核心修复 |
| 最终状态 | `READY_FOR_R3_2_INDEPENDENT_REVIEW` | `READY_FOR_R3_2_1_INDEPENDENT_REVIEW` | 状态 |

> R3.2 的独立核查结论不变；本表只描述 R3.2.1 相对 R3.2 的设计差异，不表示 R3.2 已通过或已被重置。

---

## 12. 未决问题（Unresolved Questions）

| # | 问题 | 等级 | 影响 |
|---|---|---|---|
| Q1 | Windows 目录项/rename 掉电持久性语义 | `UNKNOWN` | P1/P2 保证；需电源故障实测 |
| Q2 | 外部单调见证服务是否部署、可信与可用边界 | `DEPLOY-UNKNOWN` | 方案④可行性；P2/P3 覆盖 |
| Q3 | TPM 实际能力（NV 计数寿命、OS 失陷隔离、物理模型） | `UNKNOWN` | 方案④硬件路径；需权威 TCG 规范核实，本研究未核实，不采用 |
| Q4 | `DaclView` 是否扩展为顺序保持视图（含 owner/PROTECTED/inheritance） | `TODO` | §7.2 L1 可推项边界；canonical ordering 可验证性 |
| Q5 | 真实 Windows 多账户 AccessCheck 实测 | `UNKNOWN` | L2/L3；本轮无 `TEST-RUN` |
| Q6 | 通道/决定者密钥的生产保护与装配 | `DEPLOY-UNKNOWN`/`TODO` | P3′ 前提；当前 `PRODUCTION_WIRING_ABSENT`（`SRC`） |
| Q7 | 幂等键/RESULT 映射载体（Store/Journal） | `TODO` | P6 实现层 |
| Q8 | 强实时 P3 的同步屏障/共识机制可行性 | `NOT_ESTABLISHED`/`TODO` | P3 原始目标 |
| Q9 | 方案② append-only journal 的 crash-safe 格式与截断恢复 | `DESIGN_REQUIRED`/`TODO` | T2/T3/矩阵 2/9 的实现细节 |
| Q10 | 整机快照下水印合并后仍无法检测"曾服务更高版本" | `UNKNOWN` | P1 边界；须方案④见证（Q2） |
| Q11 | `min_base` 由 ADMIN 带外安装的信任建立过程 | `DEPLOY-UNKNOWN` | 独立锚点可信前提 |
| Q12 | `served_authorization` 与幂等记录（⑤）的载体是否同一存储 | `DESIGN_REQUIRED` | P6 恢复语义（§5.5） |

---

## 13. 下一轮独立审查检查点（任务包 §10.13 要求）

建议下一轮独立审查优先攻击以下问题：

1. §4.5 步骤 2.8 是否真的用 `config_content_identity` 而非 `record_digest` 判同版本冲突？E1–E6 六类情形是否穷尽？"合法重新激活"是否会被误判或漏判分叉？
2. §4.4 确定性输入是否真无目录枚举顺序依赖？双阶段快照（阶段 A/B/C）是否可同时满足"稳定输入"与"扫描期变更检测"？`UNPARSEABLE` 直接失败是否掩盖了可恢复的局部损坏？
3. §5.3 主方案②是否真把 commit 与 served 落到同一条记录、同一次写入？"记录级原子"的宣称是否超出 Windows append + flush 的实际能力（§5.4 `UNKNOWN`）？
4. §5.6 矩阵 3/7/10 的降维与边界表述是否诚实？"方案②下不存在 served 未更新中间态"是否成立？场景 10 是否如实标 `NOT_ESTABLISHED` 而非包装为已解决？
5. §5.4 P0–P4 编号变更是否与 R3.2 明确区分、无混用？"API 成功 ≠ 掉电持久"是否贯穿全文？
6. §6.2 P3′ 十场景是否逐一给出陈旧窗口/检测/停服/恢复？P3 是否始终 `NOT_ESTABLISHED`、P3′ 是否未冒充 P3？场景 1/2/3 窗口内放行是否如实承认为 P3 缺口？
7. §7.2 `DaclView` 不保序影响清单是否穷尽？§7.4 四类证据是否分明、L1-a 通过未被写成 L2/L3 通过？
8. §8 三层 Schema 是否真正分离稳定/动态字段？23 字段计数是否核对无重复遗漏？`served_authorization` 合并是否导致 E3 语义与 R3.2 水印不一致？
9. §9 性质总表各状态是否与 §4–§8 论证一致？是否有 `NOT_ESTABLISHED` 被包装？
10. §10 十二时序是否九要素齐全、覆盖任务包全部要求场景？T4/T7 的边界外表述是否诚实？
11. 证据分类：全文是否把设计写成已实现、把 API 成功写成掉电持久、把 Executor 拒绝写成 Service 门控、把租约有效写成对端实时 ACTIVE？

---

## 14. Evidence Classification and Limitations

### 14.1 本轮证据分类汇总

| 分类 | 覆盖内容 |
|---|---|
| `SRC` | §3 的 10 项源码事实（基线 `305a7d6`，本轮 `git show` 实读）：canonical 原语、DaclView 合并不保序、read_dacl 丢 owner/不查 PROTECTED、dacl_problems 规则 1、from_config_file 参数、抗回滚注释、单一 verify_key、Service 归属检查 |
| `TEST` | R3.1/R3.2 既有测试断言（本文件引用但未新增/运行） |
| `TEST-RUN` | **无**；本轮未运行任何测试 |
| `ARCH` | §4–§10 全部协议设计、算法、状态机、安全性质推论、故障推演 |
| `UNKNOWN` | Windows 目录项/rename 掉电语义、TPM/见证能力、L1-b/L2/L3 ACL、整机回滚可检测性、跨机时钟、P1/P2/P3 故障场景 |
| `TODO` | 信任根/commit/水印/门控/幂等实现、DaclView 顺序扩展、append journal crash-safe 格式、密钥装配 |
| `DEPLOY-UNKNOWN` | 见证服务/TPM/密钥安装/`min_base` 建立/生产装配（`PRODUCTION_WIRING_ABSENT`） |

### 14.2 权威参考

- §7.1 Windows 语义引用沿用 R3.2 §13.2 已核实的 Microsoft 官方文档（MS-DTYP 2.5.3.2 Access Check Algorithm、How AccessCheck Works、Order of ACEs in a DACL）；本轮未重新联网核查，未新增声称。
- 未核实具体条款的机制（TCG TPM 2.0 NV 单调计数器能力边界等）标 `UNKNOWN`，不编造引用。

### 14.3 最终边界声明

- 本轮**仅新增本文件**；未修改源码、测试、R3/R3.1/R3.2 规范、独立审查报告；未切分支、未 reset/clean/rebase、未 force push、未 fetch/update-ref、未改 Git 配置或 `AUTO_MERGE.lock`。
- R3.2 的独立核查结论不变；本文件不是对 R3.2 的覆盖或翻案；R3.1 的 `REJECTED` 不变。
- 本文件是**设计协议**，不是实现、不是形式化证明、不是审查通过。
- **最终状态：`READY_FOR_R3_2_1_INDEPENDENT_REVIEW`**。不解除 H1′/H2 `DESIGN_HOLD`，不进入生产装配，不进入 R-B/R-C，不宣称生产级安全。完成后停止，等待独立审查。
