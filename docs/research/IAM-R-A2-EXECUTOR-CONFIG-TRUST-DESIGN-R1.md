# IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R1

**配置信任设计补充审查与冻结准备**
**日期**：2026-12-05
**性质**：纯只读设计审查；不实现功能，不改源码/测试/脚本/配置，不切分支，不提交推送，不运行测试。
**上游报告**：`D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN.md`（2026-12-05 19:39，38349 字节）
**R-A2 参考源码基线**：`305a7d6624f73003fdfb3aac2a8ed037ad9a3a6a`
**当前 checkout**：`p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` @ `2f7dc3494db1fb59e168157512e083029293138b`

> 证据等级：`SRC` 源码事实；`TEST` 测试断言；`TEST-RUN` 本轮实际运行结果；`ARCH` 设计方案或推论；`UNKNOWN` 缺乏证据；`TODO` 尚未实现。
> **本轮未运行任何测试，因此本报告没有 `TEST-RUN` 证据。** 凡涉及真实 Windows 有效权限、跨账户行为、重解析点与特权边界者一律保留 `UNKNOWN`。

---

## 1. Git 基线与只读门禁

| 检查项 | 预期 | 实测 | 判定 |
|---|---|---|---|
| 工作仓 | 发布仓 | `D:/Research/_publish/online-agent-budget-lab` | PASS |
| 分支 | `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding` | 同名 | PASS |
| HEAD | `2f7dc3494db1fb59e168157512e083029293138b` | 同 SHA | PASS |
| 远端分支 SHA | 需实测 | `git ls-remote --heads origin <branch>` = `2f7dc34…`，与本地一致 | PASS |
| 基线对象 | `305a7d6…` | `git cat-file -t` = `commit` | PASS |
| 祖先关系 | 需实测 | `HEAD` 是基线祖先；`merge-base = 2f7dc34…`；`HEAD..305a7d6` = 19，`305a7d6..HEAD` = 0 | PASS；基线不在 checkout 中 |
| worktree / index | 需干净 | `git status --short --branch` 仅分支行；`git diff --cached --stat` 空 | PASS |
| 上一轮报告 | 需存在 | `D:/Research/_publish/IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN.md`，38349 字节 | PASS |
| R1 报告 | 需新建 | 执行前不存在 | PASS |
| `AUTO_MERGE.lock` | 保留 | 存在，0 字节，mtime `Dec 4 12:08` | **未触碰** |

源码取证方式：全部经 `git show 305a7d6:<path>` 只读读取（`ARCH`/方法事实）。未执行 `switch`/`checkout`/`fetch`/`add`/`commit`/`push`；报告写在仓库外。

---

## 2. 上一版设计结论复核

| 上一版结论 | R1 复核 | 变化 |
|---|---|---|
| 推荐方案 B（独立 Executor 配置目录 + ADMIN 签名清单） | 维持。`READY_FOR_DESIGN_FREEZE`（方案选择层面） | 不变；但有效权限仍 `UNKNOWN` |
| 方案 A 结构性不兼容 | 维持：`setup_journal_service_acl.ps1` 对 Executor DENY，`allowed_sids == (service_sid,)` 拒绝 Executor Read ACE | `SRC`，不变 |
| 方案 C 过度、DEFER | 维持 | `ARCH`，不变 |
| 三个验收重点（真实 ACL 语义 / digest 不证明来源 / 双边映射一致） | 维持，并在 R1 中补强：① DACL 形状 ≠ 有效访问；② 清单必须有**清单之外**的信任根；③ 双边一致必须加单调版本锚点，不能只靠各自合法 | `ARCH`，细化 |
| `from_config_file()` 接口需拆分 | 维持，并追加 owner / PROTECTED / 父目录链 / 重解析点检查要求 | `DESIGN_REQUIRED`，细化 |

**本轮不重做整份设计报告**；以下只补五个方向的决策依据。所有“已实现”均指基线 `305a7d6` 中确实存在的机制。

---

## 3. 签名清单与信任根

### 3.0 基线中实际存在什么

| 机制 | 基线状态 | 等级 | 证据 |
|---|---|---|---|
| Ed25519 规范化验签原语 `verify_signature(key, signature_b64, payload)` | 已实现 | `SRC` | `canonical.py:80-84` |
| 严格 JSON（拒绝重复键）`strict_json_loads` | 已实现 | `SRC` | `allocation_snapshot.py:179` |
| 内容寻址 `canonicalize_snapshot` / `compute_snapshot_id`，域分隔 `agent-allocation-trust-snapshot-v1` | 已实现，但属于 Allocation 信任快照，**不是配置清单** | `SRC` | `allocation_snapshot.py:40, 83, 127` |
| `key_id` 查找模式：由可信注册表按声明的 `key_id` 取公钥，声明本身不授权 | 已在 Allocation Receipt 验证中实现（可作设计类比） | `SRC` | `allocation_receipts.py:165, 172` |
| 配置清单 / 信任根 / `config_version` / `deployment_id` / 撤销状态 | **不存在** | `TODO` | `git grep -Ei 'manifest\|config_version\|deployment_id\|trust_root' -- src scripts` 在 R-A2 配置链无命中；`journal_service_config.py:48-69` 无版本字段 |

**结论**：签名清单与信任根全部是 `ARCH` + `TODO`，不能写成当前功能。

### 3.1 生成、签名、部署责任

1. **生成**：由可信部署主体 ADMIN 在可信环境生成清单，输入为经审批的部署登记（SID↔executor_id↔Service 实例↔版本）与两份配置的规范化内容（`ARCH`；`DESIGN_REQUIRED` 字段集合见 §8.2）。
2. **签名**：ADMIN 使用专用部署签名私钥（Ed25519，复用现有原语）对清单规范化体签名；签名体不含 `signature_b64` 自身（`ARCH`，参照 `canonical_json_bytes` + `verify_signature` 的 `SRC` 模式）。
3. **部署**：ADMIN 将清单、Service 配置、Executor 配置、信任根一并安装；Executor 配置进独立只读目录，信任根进**另一个**受保护位置（§3.2）。安装期写入、运行期只读（`ARCH`）。

### 3.2 Executor 如何获得可信验证公钥

- **必须预置信任根**：验证公钥不得放在被它验证的配置文件或清单内部。最小可行形态是**独立预置的只读信任根文件**（ADMIN 可写、Executor 只读、PROTECTED DACL），或编译进 Executor 程序包（构建期由 ADMIN 固定）。两者都未实现（`TODO`）。
- **禁止自证**：清单可声明 `key_id`，但验证公钥只能从信任根按 `key_id` 查找，清单声明不构成授权——沿用 `allocation_receipts.py:165` 的既有模式（`ARCH` + `SRC` 类比）。
- **防止配置文件自身替换公钥**：信任根与配置/清单分处不同 DACL 边界、不同路径；`from_config_file()` 与清单验证都不接受调用方传入的“公钥内容”，只接受 `key_id`（`DESIGN_REQUIRED`）。
- **为何不能只靠目录隔离**：若信任根与配置同目录且 Executor 只读，仍共享同一安装主体；独立目录 + 独立 DACL + 路径白名单才能阻止“换配置时顺带换根”（`ARCH`）。

### 3.3 轮换、撤销与多版本兼容

| 事项 | 规则 | 等级 |
|---|---|---|
| 密钥标识 | 信任根维护 `key_id → {public_key, state, not_before, not_after}`；state ∈ `ACTIVE`/`RETIRED`/`REVOKED` | `DESIGN_REQUIRED` |
| 正常轮换 | ADMIN 先向信任根加入新 ACTIVE key，再用新 key 签发新版本清单；旧 key 转 RETIRED，仅用于历史验证 | `ARCH` |
| 撤销 | ADMIN 将 key 置 REVOKED；该 key 签发的清单不再被接受用于**新部署/新请求** | `ARCH` |
| 多版本兼容 | 同时对 ACTIVE 与 RETIRED key 验签可支持过渡期；REVOKED 不接受新请求 | `ARCH` |
| 历史 Journal Entry | 旧版本签名条目的历史有效性不由当前 key 状态追溯否定；但历史验证属于 R-C 公钥注册表边界，**本任务不推进** | `UNKNOWN` / 边界外 |
| 当前实现 | 上述状态机均不存在 | `TODO` |

### 3.4 SYSTEM / Administrators / 部署主体的威胁模型地位

| 主体 | 地位 | 能否被代码防住 | 等级 |
|---|---|---|---|
| SYSTEM (`S-1-5-18`) | Windows 平台 TCB；按设计可取得所有权、修改任意 DACL | **不能**；代码只能依赖 OS 完整性 | `ARCH` / `UNKNOWN`（实际特权取决于部署） |
| Administrators (`S-1-5-32-544`) | 同上，平台 TCB；当前 DACL 授予 FullControl（`SRC`） | **不能**；凭据失陷即边界失效 | `ARCH` |
| ADMIN 部署主体 | 清单签名与信任根的持有者，是**信任根本身**，不是被代码验证的对象 | 不能；只能靠带外审计（当前仓库无配置审计实现） | `ARCH` + `TODO` |
| 当前 Executor | 被约束主体；可预置只读、无写/改 DACL/改 owner | 是（依赖正确 ACL + 非管理员运行） | `ARCH` + `UNKNOWN`（需实测） |

### 3.5 四个必答问题

1. **配置清单和普通配置文件同时被替换，如何检测？** 用清单之外的预置信任根验签：伪造清单签不出合法签名 → 加载失败；同时普通配置的 digest 也匹配不上清单 → 双重失败关闭（`ARCH`）。若信任根同时被替换，则**无法检测来源替换**（§3.5-3）。
2. **能替换清单但不能替换预置信任根，能否伪造合法配置？** 不能，除非签名私钥也泄露；未知 `key_id`、失效签名、撤销 key 都 fail closed（`ARCH` + `DESIGN_REQUIRED`）。
3. **信任根被替换，还能保证什么？** 只能保证：本地配置内容与（被替换的）清单一致、OS token 绑定仍可做、Service 私钥若未被窃取则 Journal 签名仍可信。**不能保证配置来源真实性**；攻击者可用自己的 key 签一份“合法”清单，系统会接受。因此信任根失陷后该性质即失效（`ARCH`）。
4. **验签失败 / 未知 key / 已撤销 key 是否一律 fail closed？** 是，且不得回退到未签名配置或“内容 digest 相同就放行”（`DESIGN_REQUIRED`；基线无此路径，`TODO`）。

---

## 4. 配置版本与回滚保护

### 4.1 四个标识的严格区分

| 字段 | 语义 | 能否由 Executor 修改 | 基线状态 |
|---|---|---|---|
| `config_version` | 同一 `deployment_id` 内单调递增整数 | 不能（须由清单签名 + 外部锚点约束） | `TODO` |
| `deployment_id` | 部署实例标识；完整重部署时更换 | 不能 | `TODO` |
| `manifest_digest` | 清单规范化体（不含签名）的 sha256 | 不能（重算会与配置内绑定值不符） | `TODO` |
| `key_id` | 签名密钥标识，仅用于在信任根查公钥 | 不能（声明不授权） | `TODO` |

**关键判定**：**仅添加 `config_version` 字段不能阻止回滚**（`ARCH`）。能替换配置文件的攻击者同样能替换版本字段为任意值；若旧配置自带旧签名清单，仍会通过验签。必须同时具备：① 清单签名；② 一个 Executor 不可写、进程重启后仍持久的**最低可接受版本锚点**；③ 单调版本比较。

### 4.2 最低可接受版本由谁维护

- `DESIGN_REQUIRED`：最小可行锚点是**预置信任根中由 ADMIN 维护的 `min_config_version` + `deployment_id`**。信任根对 Executor 只读（DACL 保证），Executor 只能读不能降；降低版本需要 ADMIN 写信任根。
- 进程重启后保持：信任根与已验证配置落盘，不从内存重建；每次启动重新验签与比较（`ARCH`）。
- 若版本状态存储也被攻击者控制：安全边界退化为 OS token 绑定 + Service 签名私钥保密；**来源真实性与回滚保护均失效**，但仍不自动授予跨 executor 执行权（`ARCH`）。
- 若采用独立 high-water-mark 状态文件：其更新须原子（写临时文件 + 改名 + PROTECTED DACL），Windows 下的实际原子性与权限继承行为 `UNKNOWN`，须实测。

### 4.3 版本状态模型

| 场景 | 规则 | 等级 |
|---|---|---|
| 首次部署 | 信任根存在，`deployment_id` 匹配，`config_version >= min_config_version`，清单验签通过；否则不启动 | `DESIGN_REQUIRED` |
| 正常升级 | ADMIN 发布新清单/两份配置，版本 +1；两端分别验签、核对方 digest；都通过后才切换 | `ARCH` |
| Service 配置先更新 | Executor 看到版本不一致 → fail closed，不执行新请求；Service 侧不因 Executor 旧版本降级 | `ARCH` |
| Executor 配置先更新 | 同上，Executor 加载新配置但校验对侧失败 → fail closed；不混用 | `ARCH` |
| 两侧版本不一致 | 一律 fail closed，不以任一侧为准 | `DESIGN_REQUIRED` |
| 更新中途失败 | 旧配置保留至双端一致；不自动提升 `min_config_version`；由 ADMIN 重跑安装恢复一致 | `ARCH` |
| 恢复旧配置 | `config_version < min_config_version` → 拒绝；旧清单只有在版本仍被接受且 key 未撤销时才可用 | `DESIGN_REQUIRED` |
| 密钥轮换 | 先加新 key，再签新清单，最后撤销旧 key；版本与 key 状态独立 | `ARCH` |
| 配置撤销 | 信任根标记撤销的 `deployment_id`/版本区间不再被接受；历史条目验证属 R-C 边界 | `UNKNOWN` |

### 4.4 状态持久化边界

`ARCH` + `UNKNOWN`：本阶段只冻结规则，不假定 Windows 文件系统能给出跨进程原子更新或不可绕过的高水位存储；相关实测列入 §9。

---

## 5. Windows ACL 有效权限矩阵（方案 B）

### 5.0 先区分“DACL 形状检查”与“有效访问”

- `verify_private_file()` 只解析**单个对象显式 DACL** 的 ACE 形状：allow 主体白名单、forbidden 读写位、expected DENY、未解析 ACE（`SRC`，`journal_fileacl.py:274-395`）。
- 它**不计算有效访问**：不考虑组成员身份、owner 隐含的 `READ_CONTROL`/`WRITE_DAC`、父目录遍历、继承标志、重解析点、调试特权（`SRC` 推论）。
- `read_dacl()` 取到 owner SID 却丢弃（`DaclView` 无 owner 字段），且不检查 `PROTECTED_DACL_SECURITY_INFORMATION`（`SRC`，`journal_fileacl.py:149-252`）。
- `from_config_file()` 只检查配置文件本身，不检查父目录链（`SRC`，`journal_identity.py:688-692`）。
- **结论**：当前机制不能证明“Executor 实际可读且不可写”，只能证明 DACL 形状符合策略；真实有效访问 `UNKNOWN`，须双账户实测（`ARCH`）。

### 5.1 Executor 配置文件权限矩阵

图例：`ALLOW` 允许；`DENY` 显式拒绝或不在白名单导致拒绝；`CONDITIONAL` 取决于具体 ACE/TCB；`UNKNOWN` 需实测。

| 操作 | Journal Service | 当前 Executor | 其他 Executor | SYSTEM | Administrators | ADMIN 部署主体 | 其他普通账户 |
|---|---|---|---|---|---|---|---|
| 文件读取 | `CONDITIONAL`（可选校验） | `ALLOW`（**必需**） | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `ALLOW` | `DENY` |
| 文件写入 | `DENY` | `DENY`（**必需**） | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `ALLOW`（安装期） | `DENY` |
| 文件删除 | `DENY` | `DENY` | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `CONDITIONAL`（更新期） | `DENY` |
| 重命名/替换 | `DENY` | `DENY` | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `CONDITIONAL`（更新期） | `DENY` |
| 修改 DACL (`WRITE_DAC`) | `DENY` | `DENY` | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `ALLOW` | `DENY` |
| 修改 Owner (`WRITE_OWNER`) | `DENY` | `DENY` | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `ALLOW` | `DENY` |
| 父目录遍历 | `ALLOW` | `ALLOW`（**必需**） | `DENY` | `ALLOW` | `ALLOW` | `ALLOW` | `DENY` |
| 父目录创建/删除/替换子项 | `DENY` | `DENY`（**必需**） | `DENY` | `ALLOW`（TCB） | `ALLOW`（TCB） | `ALLOW`（安装期） | `DENY` |

### 5.2 逐项依据

1. **文件 DACL 与父目录 DACL 的组合**：有效访问 = 每一级父目录的 traverse 权限 ∧ 文件本身的相应权限；任一环节 DENY 即拒绝（`ARCH`）。当前 `from_config_file()` 只读路径字符串，不逐级校验（`SRC`），故列为 `DESIGN_REQUIRED` + `UNKNOWN`。
2. **Owner / WRITE_DAC / WRITE_OWNER**：Windows owner 隐含 `READ_CONTROL` 与 `WRITE_DAC`；若 Executor SID 是 owner，即使 DACL 无写 ACE 也可能改 DACL 并提权（`ARCH`）。`read_dacl()` 丢弃 owner（`SRC`），当前检查发现不了；必须冻结 owner ∈ {ADMIN 部署主体, Administrators, SYSTEM}（`DESIGN_REQUIRED`）。
3. **DACL 继承与 PROTECTED_DACL**：父目录的 broad grant 可经继承泄漏到文件；`restrict_to_sids()` 能设置 PROTECTED DACL（`SRC`，`journal_fileacl.py:397-460`），但 `verify_private_file()` 不检查该标志（`SRC`）→ 加载器应要求文件与目录均 PROTECTED（`DESIGN_REQUIRED`）；实际继承行为 `UNKNOWN`。
4. **NULL DACL**：`read_dacl()` 将 NULL DACL 表示为 `{S-1-1-0: GENERIC_ALL}` 从而被白名单拒绝（`SRC`）；这是**文件**级保护，**父目录** NULL DACL 当前不检查（`SRC`）→ `UNKNOWN`。
5. **重解析点与路径替换**：`from_config_file()` 直接 `Path(path).read_text()`，未做 `os.path.realpath` 比对、未拒绝 junction/symlink（`SRC`）。若 Executor 能在父目录创建子项，可把路径指向可控文件（`ARCH`）→ 必须冻结“路径解析后等于预期规范路径、链路无重解析点”，Windows 行为 `UNKNOWN`。
6. **SYSTEM / Administrators 特殊边界**：按 Windows 设计可取得所有权/绕 DACL，属于 TCB；表中的 `ALLOW` 是能力描述，**不是安全承诺**。代码无法防住其滥用（`ARCH`）；具体部署中的实际特权与审计能力 `UNKNOWN`。

### 5.3 必须由双账户环境验证的权限项

见 §9；在验证前，本矩阵中除源码直接规定的 ACE 形状外，所有“有效访问”结论均为 `UNKNOWN`。

---

## 6. 三方映射与部署清单绑定

### 6.1 建议字段（`DESIGN_REQUIRED`，尚未实现）

**签名清单（manifest body，不含 `signature_b64`）**

```
schema, deployment_id, config_version,
journal_service_sid, executor_sid, executor_id,
service_config_digest, executor_config_digest,
signing_key_id, manifest_digest, not_before?, not_after?
```

**Executor 本地配置**：`sid_to_executor_id`、`deployment_id`、`config_version`、`manifest_digest`、`journal_service_sid`（或由调用方传入）。
**Service 配置**：`os_identity_to_executor_ids`、`journal_service_sid`、`executor_public_keys`、`allowed_client_sids`、`deployment_id`、`config_version`（后两者 `TODO`）。
**信任根**：`deployment_id`、`min_config_version`、`key_id → {public_key, state, not_before, not_after}`。
**Journal INTENT**：当前已含签名与 `executor_id`（`SRC`），**未见** `deployment_id`/`config_version`（`TODO`）；是否新增属后续实现决策，不在本阶段改动。

### 6.2 验证顺序（建议，`ARCH`）

1. `ProcessIdentityProvider.authenticate()` 取当前 Executor 进程真实 OS token SID（`SRC` 提供机制）。
2. 读取预置信任根（只读），按 `key_id` 取公钥；检查 `key_id` 非 REVOKED（`TODO`）。
3. 读取清单，验签；检查 `deployment_id` 与信任根一致、`config_version >= min_config_version`、时间有效（`TODO`）。
4. 计算清单规范化体 digest，与 Executor 配置中的 `manifest_digest` 比对（`TODO`）。
5. `from_config_file()` 按 §5/§8 的 ACL 契约加载配置（`SRC` 提供部分机制，接口需扩展）；计算 Executor 配置 digest，与清单的 `executor_config_digest` 比对。
6. 校验 `sid_to_executor_id[executor_sid] == manifest.executor_id`，且 `manifest.journal_service_sid == service_sid`（`TODO`）。
7. `resolve()` 得到本地 executor_id，与 manifest executor_id 比对（`SRC` 提供机制）。
8. 每次新请求：取已签名 INTENT。Service 在返回前已验签并做 `_require_entry_owner`（`SRC`：`journal_service.py:270-286, 307-334, 346-352`）；Executor `_require_local_identity()` 比对 INTENT.executor_id 与本地解析值（`SRC`：`journal_backed_executor.py:711-723`）。
9. Replay：整窗只读预检后逐条比对，异属条目令整次 fail closed（`SRC`：`journal_backed_executor.py:912-950`）。

> 注意：`JournalClient` 自身**不验签**，它信任 Service 在 pipe 返回的已验证条目（`SRC`：`journal_client.py:144-196` + `journal_service.py` 上述路径）。因此清单信任根与 Journal 验签信任根是两条独立链路，不可互相替代（`ARCH`）。

### 6.3 场景裁决

| 场景 | 裁决 | 等级 |
|---|---|---|
| SID 映射不一致（任一侧） | 拒绝启动/拒绝执行，fail closed | `DESIGN_REQUIRED` |
| executor_id 被替换 | 若只改配置 → digest 不符；若连清单一起改 → 验签不符；若信任根也改 → 不可检测 | `ARCH` |
| 两侧 `deployment_id` 不同 | 拒绝启动/执行 | `DESIGN_REQUIRED` |
| 配置版本不同 | 拒绝启动/执行，不以任一侧为准 | `DESIGN_REQUIRED` |
| INTENT 来自旧部署版本 | **区分**：作为新请求授权依据必须拒绝（当前 INTENT 无版本字段，需新增后才可判定，`TODO`）；作为历史事实，只要签名可验且当时归属一致，不因当前版本变化而追溯失效 | `ARCH` + `UNKNOWN` |
| 撤销后仍存在历史 Journal Entry | 撤销影响新部署/新请求；历史条目的验证依赖历史密钥归档，属 R-C 边界，本阶段不推进 | `UNKNOWN` / 边界外 |

**明确边界**：历史 Journal Entry 的合法性（“过去发生过什么”）与当前 Executor 是否有权执行新请求（“现在允许做什么”）是两个不同判断（`ARCH`）。当前源码只做到了“当前本地 OS 身份 == 已签名 INTENT.executor_id”（`SRC`），没有部署版本维度的判断（`TODO`）。

---

## 7. 威胁与失败场景

| 场景 | 能否修改/检测 | 结论 | 等级 |
|---|---|---|---|
| 普通账户修改 Executor 配置 | 正确 DACL 下不能写；若内容变化，清单 digest 不符可检测 | 依赖 ACL 生效；未实测 | `ARCH` + `UNKNOWN` |
| 其他 Executor 替换配置 | 正确 DACL 下既不能读也不能写/替换；若父目录可写则可替换，随后 digest/验签失败 | 目录 DACL 是关键；未实测 | `ARCH` + `UNKNOWN` |
| 配置和清单同时替换 | 预置信任根验签阻止；信任根未替换则无法伪造合法清单 | 信任根是唯一来源认证锚点 | `ARCH` |
| 旧签名清单重放 | 单调 `config_version` + 信任根中 `min_config_version` + `deployment_id` 检测；仅版本字段不足 | 需要外部锚点 | `DESIGN_REQUIRED` |
| Service/Executor 版本不一致 | fail closed，不混用；部署中断保留旧版本至双端一致 | 规则可冻结 | `DESIGN_REQUIRED` |
| 部署中断 | 不自动推进；ADMIN 重跑安装到一致状态；旧配置保留但受 `min_config_version` 约束 | 恢复流程属部署 SOP | `ARCH` |
| SYSTEM / 管理员滥用 | 代码防不住；安全保证边界止于 OS 完整性与带外审计 | 不宣称已防住 | `ARCH` + `UNKNOWN` |
| 信任根密钥泄露 | ADMIN 撤销 `key_id`、加入新 key、重签全部清单；撤销 key 签发物拒绝新请求；历史条目属 R-C 边界 | 恢复需要 ADMIN 重置信任根 | `ARCH` + `UNKNOWN` |

补充失败语义：验签失败 / 未知 `key_id` / 已撤销 `key_id` / DACL 不安全 / 配置缺失 / 版本低于最小值 → 一律 fail closed，不降级为“内容一致即信任”（`DESIGN_REQUIRED`）。

---

## 8. 最终设计裁决

| # | 决策 | 结论 | 等级 |
|---|---|---|---|
| 1 | 是否继续推荐方案 B | 继续推荐；独立 Executor 配置目录 + ADMIN 签名清单。**有效 ACL 行为仍未验证** | `READY_FOR_DESIGN_FREEZE`（选择）/ `UNKNOWN`（Windows 有效权限） |
| 2 | 签名清单最小字段集合 | `schema, deployment_id, config_version, journal_service_sid, executor_sid, executor_id, service_config_digest, executor_config_digest, signing_key_id, manifest_digest`；时间窗可选。精确集合须独立冻结 | `DESIGN_REQUIRED` |
| 3 | 信任根安装与保护 | 预置在**独立于配置与清单**的受保护位置（只读文件 + PROTECTED DACL，或构建期固化）；公钥只按 `key_id` 从信任根取；ADMIN 独占写入 | `DESIGN_REQUIRED` |
| 4 | 配置更新与回滚保护 | 清单签名 + `deployment_id` + 单调 `config_version` + 信任根内 Executor 不可写的 `min_config_version`；双端一致才切换；不以单字段防回滚 | `DESIGN_REQUIRED` |
| 5 | Service/Executor 一致性验证 | 按 §6.2 顺序：信任根 → 清单验签/版本 → 双边 digest → SID 映射 → `resolve()` → INTENT 归属；任一步失败即拒绝 | `DESIGN_REQUIRED` |
| 6 | `from_config_file()` ACL 接口契约 | 拆分 `allowed_read_sids`/`allowed_write_sids`/`forbidden_*`/`expected_deny_sids`；`service_sid` 保持独立锚点；新增 owner 检查、PROTECTED 检查、父目录链检查、重解析点拒绝；不得把 Executor SID 加进 `allowed_sids` | `DESIGN_REQUIRED` |
| 7 | Windows 双账户实测必测项 | §9 全部项目；当前均未执行 | `UNKNOWN` |

**未解除的边界**：本阶段**不**宣称 H1′/H2 的 `DESIGN_HOLD` 已解除；**不**推进 R-B Store 归属、R-C Receipt V4 与公钥注册表；**不**宣称系统已具备生产级 Windows 身份隔离（`ARCH`）。

---

## 9. Windows 双账户实测清单

以下全部为 `UNKNOWN`，须在真实 Windows 双账户环境由 ADMIN 执行；本轮未运行任何测试。

1. 建立 `jrnl_svc_acct` / `exec_acct` / 第二 Executor 账户，查询真实 SID，确认与清单登记一致。
2. 以 `exec_acct` 读取 Executor 配置：**必须成功**（验证 Read ACE + 父目录 traverse 是真实有效权限，而非 DACL 形状推断）。
3. 以 `exec_acct` 尝试写入、删除、改名、替换、改 DACL、改 owner：**必须全部失败**。
4. 以第二个 Executor 账户尝试读取配置与父目录遍历：**必须失败**。
5. 检查文件与父目录均为 PROTECTED DACL、无 broad principal allow ACE、无意外继承 ACE。
6. 检查 owner 不是 Executor SID；尝试以 Executor 触发 owner 隐含权限：**必须失败**。
7. NULL DACL、过宽 DACL、未知 ACE 类型：加载必须 fail closed。
8. 父目录 NULL DACL / 过宽 DACL：当前代码不检查，须实测确认风险并决定补检（`DESIGN_REQUIRED`）。
9. 在配置路径上放置 junction/symlink：当前代码不检查，须实测确认风险（`DESIGN_REQUIRED`）。
10. 清单四组测试：合法、配置篡改、清单篡改、配置+清单同时篡改（信任根不变）→ 后三者必须失败。
11. 信任根被替换的对照实验：记录系统仍保留哪些保证（用于验证 §3.5-3 推论）。
12. 未知 `key_id`、已撤销 `key_id`、旧签名清单重放：必须失败。
13. 版本矩阵：Service 先更新、Executor 先更新、两侧不一致、更新中断、恢复旧配置 → 必须 fail closed 或按 §4.3 恢复。
14. 进程重启后 `min_config_version` 与信任根状态持久化正确。
15. 真实 Named Pipe impersonation 得到的 SID 与本地 `ProcessIdentityProvider` 得到的 SID 分别进入各自判断，互不替代；异属条目 Replay 整次 fail closed。
16. SYSTEM / Administrators 实际可绕 DACL 的行为记录为 TCB 边界，不作为测试失败项。

---

## 10. 生产装配阶段的前置条件

R1 审查通过后，仍须先冻结以下输入，才能拆分后续四个有依赖关系的阶段：

1. **设计冻结**：本 R1 报告经独立审查通过；方案 B 与三条验收重点被正式冻结。
2. **清单字段与信任根机制冻结**：§8.2 精确字段集合、信任根形态（独立文件 vs 构建期固化）、`key_id` 状态机与撤销流程。
3. **ACL 契约实现规范批准**：owner / PROTECTED / 父目录链 / 重解析点检查，以及 `from_config_file()` 参数拆分；明确不得用“把 Executor SID 加进 `allowed_sids`”的捷径。
4. **版本锚点机制冻结**：`min_config_version` 存放位置、写入主体、重启持久化与失败处理。
5. **配置生成器修订**：SID 主键输入、版本/部署字段、清单生成与签名（基线生成器仍用账户名主键，`SRC`）。
6. **四个依赖阶段**：① ACL 契约实现 → ② 配置清单生成与验证 → ③ Executor 生产装配（`require_production_identity=True`）→ ④ Windows 双账户集成测试。不得跳序。
7. **边界保持**：不改 R-A2 已冻结源码、不改 C2-C1-R1-R2、不提前进入 R-B/R-C、不宣称 H1′/H2 `DESIGN_HOLD` 解除、不宣称生产级 Windows 身份隔离。

---

## 边界声明

- 本轮**未修改**仓库任何文件；未建分支、未提交、未推送、未运行测试或部署脚本；`AUTO_MERGE.lock` 未触碰。
- 最终核验：分支 `p2-5-1-c-2-b2-3-1-b1-4-6-c2-c1-r1-r2-virgin-digest-binding`，HEAD `2f7dc34…`，`git status --short --branch` 仅显示分支行，index 无差异。
- 报告写在仓库外：`D:\Research\_publish\IAM-R-A2-EXECUTOR-CONFIG-TRUST-DESIGN-R1.md`。
- 完成后**停止**，等待独立审查；本阶段出口是“可冻结的配置信任规范”，不是生产代码。
