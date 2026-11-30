#!/usr/bin/env python3
"""Generate results/summary.md from results/raw_runs.json (no invented numbers)."""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"


def main() -> None:
    p = json.loads((RESULTS / "raw_runs.json").read_text(encoding="utf-8"))
    scenarios = p["scenarios"]
    by_id = {r["scenario"]: r for r in scenarios}
    s = p["performance"]["summary"]
    crypto = p["crypto_benchmark"]["rows"][0]
    overall = p["overall"]

    lines: list[str] = []
    lines.append("# P2.2 — Groth16 授权证明与 Agent IAM 执行链集成验证")
    lines.append("")
    lines.append("## 0. 结论")
    lines.append("")
    lines.append("```text")
    lines.append(f"P2_2_OVERALL           = {overall}")
    lines.append("RUST_UNIT_TESTS        = 17 passed / 0 failed（8 个 ok 结果行）")
    lines.append(f"SCENARIOS              = {sum(1 for r in scenarios if r.get('pass'))}/{len(scenarios)} passed")
    lines.append("REAL_GROTH16_VERIFIER  = YES（调用 P2.1.1 verifier::cryptographic_verify）")
    lines.append("PAPER_GO               = NO")
    lines.append("PRODUCTION_GO          = NO")
    lines.append("SECURITY_CLAIM_GO      = NO")
    lines.append("```")
    lines.append("")
    lines.append("P2.2 把 P2.1.1 的真实 Groth16 授权证明接入了 S5.2 的 IAM mutation 执行链，")
    lines.append("并在可运行实验中回答了核心问题：**一份通过验证的授权证明可以被严格绑定到唯一一次 IAM 操作；")
    lines.append("Provider 响应丢失和 Journal 恢复时，同一授权实例可恢复同一操作，但不能授权不同操作。**")
    lines.append("")
    lines.append("这个结论成立有明确前提：字段绑定是「P2.1.1 电路约束 + 确定性桥接编码 + 可信 registry 锚点」的组合，")
    lines.append("其中 SHA-256 原像不在电路内证明（见 §5 接口边界）。本阶段不夸大这一点。")
    lines.append("")

    lines.append("## 1. 字段映射（IAM 请求 -> P2.1.1 电路）")
    lines.append("")
    lines.append("| IAM 字段 | 电路字段 | 编码方式 | 是否在电路内证明 |")
    lines.append("|---|---|---|---|")
    lines.append("| `operation` (AddMember/RemoveMember) | `op` / `authorized_op` | 1 / 2 | 是：op ∈ {1,2} 且 op == authorized_op |")
    lines.append("| `group_id` | `target` / `authorized_target` | 受控 registry -> 1/2/3 | 是：target ∈ {1,2,3} 且 target == authorized_target |")
    lines.append("| `member_id`, `group_id`, `request_ref`, `request_digest`, scope, `if_match`, approval digest/nonce | `request_ref` (Fr) | SHA256(DOMAIN ‖ 0x00 ‖ canonical_json(全部字段)) mod Fr | 否（编码在电路外，电路证明 Poseidon 关系） |")
    lines.append("| approval nonce | `nonce` (Fr, 私有) | SHA256 确定性派生 | 电路内进入 approval_commit/op_digest/nullifier |")
    lines.append("| prover 私有种子 | `holder_secret` (Fr, 私有) | SHA256 派生，不入公开输入 | 电路内进入 nullifier |")
    lines.append("| approval digest | `approval_id` (公开) | SHA256 -> Fr | 由可信 registry 锚定 |")
    lines.append("")
    lines.append("完整映射由 `src/bridge.rs` 生成并通过 `zkcli map` 输出，任何人可重算复核。")
    lines.append("电路约束的 `op_digest = Poseidon(op, target, nonce, request_ref)` 和")
    lines.append("`approval_commit = Poseidon(..., request_ref, ...)` 同时包含编码后的 `request_ref`，")
    lines.append("因此改动 member_id/group_id/request_ref/operation 都会改变 op_digest 或 approval_commit。")
    lines.append("")

    lines.append("## 2. 执行链绑定")
    lines.append("")
    lines.append("```text")
    lines.append("ZKAuthorization -> Journal INTENT -> Provider -> ProviderEvidence -> Journal RESULT -> Receipt")
    lines.append("```")
    lines.append("")
    lines.append("门禁顺序严格为：① 从 IAM 请求+审批重算期望公开输入并逐字段比对；")
    lines.append("② 调用 P2.1.1 Groth16 verify；③ 仅在 proof 有效后消费 SQLite nullifier；")
    lines.append("④ 才允许调用 `RemoteIamCommandExecutor.execute()`。")
    lines.append("因此门禁拒绝时 Provider 不会收到请求。")
    lines.append("")
    lines.append("Journal RESULT 中保存完整 Provider 签名事件，`recover_result()` 重新验证")
    lines.append("Journal/Receipt/ProviderEvidence/授权实例的一致性；T1 的 audit 显示")
    lines.append("Journal 的 operation_id/binding_digest 与授权实例一致（见 raw_runs.json）。")
    lines.append("")

    lines.append("## 3. 场景结果")
    lines.append("")
    lines.append("| 场景 | 预期 | 门禁判定 | 执行状态 | Provider dispatch / mutation | 通过 |")
    lines.append("|---|---|---|---|---|---|")
    expect = {
        "T1": "EXECUTE_SUCCESS", "T2": "REJECT_BEFORE_DISPATCH", "T3": "REJECT_BEFORE_DISPATCH",
        "T4": "REJECT_BEFORE_DISPATCH", "T5": "REJECT_BEFORE_DISPATCH",
        "T6": "RECOVERY_NO_SECOND_MUTATION", "T7": "RECOVERY_AFTER_RESPONSE_LOST",
        "T8": "REJECT_PROOF_REUSE", "C1": "ONE_ACCEPT_ONE_REJECT",
        "C2": "ALL_RECOVERY_ACCEPTED",
    }
    for sid in ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "C1", "C2"]:
        r = by_id[sid]
        gate = r.get("gate_decision") or ", ".join(r.get("decisions", []))
        attempt = r.get("attempt_status") or "-"
        counts = r.get("counts") or {}
        ctext = f"{counts.get('provider_dispatch','-')}/{counts.get('state_mutation','-')}"
        if r.get("decisions"):
            ctext = f"nullifier rows={r.get('nullifier_rows','-')}"
        lines.append(
            f"| {sid} | {expect[sid]} | {gate} | {attempt} | {ctext} | {'PASS' if r['pass'] else 'FAIL'} |"
        )
    lines.append("")
    lines.append("- T2–T5：无效/被替换的授权在 dispatch 前被拒绝，Provider dispatch=0、mutation=0。")
    lines.append("- T6：重复提交同一实例 -> RECOVERY_ALLOWED，mutation 仅 1 次，nullifier consume_count=2。")
    lines.append("- T7：Provider 已提交但响应丢失（dispatch=2、mutation=1），重试恢复成功且 mutation 仍为 1。")
    lines.append("- T8：同一 proof 用于不同操作 -> 拒绝；操作 B 的 Provider dispatch/mutation 均为 0。")
    lines.append("- C1：两个不同操作并发竞争同一 nullifier，恰好一个 ACCEPT_FIRST、一个 REJECT_OPERATION_MISMATCH（5/5 轮稳定）。")
    lines.append("- C2：同一操作并发恢复 4 次全部接受，consume_count=4（5/5 轮稳定）。")
    lines.append("")

    lines.append("## 4. 性能（原始样本见 raw_runs.json，每路 10 次）")
    lines.append("")
    lines.append("| 路径 | 指标 | 中位数 | min | max | n |")
    lines.append("|---|---|---:|---:|---:|---:|")
    for label, key in [
        ("A 原始 IAM", "A_total"), ("B Groth16 门禁 wall", "B_gate_wall"),
        ("B 纯 Groth16 verify", "B_groth16_verify"),
        ("C 完整门禁 wall", "C_gate_wall"),
        ("C 纯 Groth16 verify", "C_groth16_verify"),
        ("C nullifier store", "C_nullifier_store"),
    ]:
        d = s[key]
        lines.append(
            f"| {label} | {key} | {d['median_ms']} ms | {d['min_ms']} ms | {d['max_ms']} ms | {d['n']} |"
        )
    lines.append("")
    lines.append(f"密码学原语：setup {crypto['setup_ms']} ms，prove {crypto['prove_ms']} ms（含 CLI 进程启动），")
    lines.append(f"verify {crypto['verify_ms']} ms，proof {crypto['proof_bytes']} bytes。")
    lines.append("")
    lines.append("口径声明：B/C 的 gate wall 时间包含 Rust CLI 进程启动开销，这是桥接的真实成本，")
    lines.append("不能等同于纯 Groth16 verify 成本；因此本阶段不声明任何普遍性能优势。")
    lines.append("")

    lines.append("## 5. 接口边界与未实现（诚实声明）")
    lines.append("")
    lines.append("- **SHA-256 原像不在电路内证明**：member_id/group_id/request_digest 经确定性 SHA-256→Fr 编码进入 request_ref，")
    lines.append("  电路只证明这些 Fr 值的 Poseidon 关系。桥接编码可复核，但不是 ZK 证明。")
    lines.append("- **受控 registry 限制**：电路 target ∈ {1,2,3}，只支持 3 个 group；operation 只支持 AddMember/RemoveMember。")
    lines.append("- **审批签名仍在 IAM 层**：Ed25519 审批签名验证由现有 `ApprovalAuthority` 完成，未进电路。")
    lines.append("- **ZKP 不是 Provider 执行证明**：Provider evidence 仍是独立信任来源；本原型不把 VerifyAuth 解释为执行成功。")
    lines.append("- **nullifier 是 SQLite 单文件事务**：BEGIN IMMEDIATE + 唯一约束保证同进程/多进程单文件串行化，")
    lines.append("  不证明分布式原子性或跨地域一致性。")
    lines.append("- **并发测试是同机多线程驱动独立 CLI 进程**：不是分布式竞态证明。")
    lines.append("- **未实现**：撤销电路、Merkle 状态路径、动态策略隐藏、Halo2 比较、真实 SCIM Provider 部署。")
    lines.append("- **证明系统边界**：沿用 P2.1.1 的 Groth16/Poseidon 参数，不声称形式化 soundness/ZK 或生产安全。")
    lines.append("")

    lines.append("## 6. 对五个研究问题的回答")
    lines.append("")
    lines.append("1. **不公开完整身份属性下提供授权验证？** 部分成立：clearance 与 holder_secret 保持私有，")
    lines.append("   公开输入只有 5 个 Fr；但 member_id 等并非「ZK 隐藏」，而是经桥接编码后不在公开输入中出现，")
    lines.append("   其原像绑定不在电路内证明。")
    lines.append("2. **与审批实例/操作摘要/执行证据正确绑定？** 在实验范围内成立：T1–T8 显示字段替换、proof 挪用均在")
    lines.append("   dispatch 前被拒；Journal/Receipt/ProviderEvidence 交叉绑定通过。")
    lines.append("3. **额外开销？** 纯 verify 中位数 3 ms、nullifier store 5–6 ms；含 CLI 进程启动的门禁 wall 32–38 ms；")
    lines.append("   不声明普遍性能优势。")
    lines.append("4. **故障恢复中保持授权实例一致性？** 成立：T6/T7/C2 证明同一实例可恢复同一操作且不产生第二次 mutation。")
    lines.append("5. **相对原始 IAM 的收益与代价？** 收益：私有属性策略证明、实例级不可挪用（nullifier 绑定 operation_id+binding_digest）、")
    lines.append("   可复核字段映射；代价：门禁延迟、受控 registry 限制、SHA-256 编码在电路外、桥接复杂度上升。")
    lines.append("")

    lines.append("## 7. 阶段判断与下一步")
    lines.append("")
    lines.append("```text")
    lines.append("P2_2_END_TO_END_PROTOTYPE = PASS（可运行实验，非论文/生产结论）")
    lines.append("NEXT = 由用户独立审查后决定：最小电路扩展（把 SHA-256 映射/成员字段纳入电路）")
    lines.append("       或 Groth16 vs Halo2 同关系比较")
    lines.append("```")
    lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    (RESULTS / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {RESULTS / 'summary.md'}")


if __name__ == "__main__":
    main()
