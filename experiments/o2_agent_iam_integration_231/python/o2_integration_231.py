"""P2.3.2.3.1 adapter over the frozen P2.3.2.3 O2 integration module.

Only this adapter and its sibling CLI are added. Frozen P2.3.2.3 files are
imported read-only; no original source, evidence or report is modified.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from experiments.o2_agent_iam_integration.python import o2_integration as base
from experiments.agent_iam_zkp_iam_integration.python import zk_gate

PHASE_ID = "p2-3-2-3-1-verifier-metadata-and-link-binding"
NEW_ROOT = Path(__file__).resolve().parents[1]
NEW_BIN = NEW_ROOT / "target" / "release" / "o2cli231.exe"
WORKTREE_ROOT = NEW_ROOT.parent.parent
FROZEN_P2323_ROOT = WORKTREE_ROOT.parent / "online-agent-budget-lab-p2-3-2-3-o2-agent-iam-integration"
FROZEN_LEGACY_BIN = (
    FROZEN_P2323_ROOT
    / "experiments"
    / "agent_iam_zkp_iam_integration"
    / "target"
    / "release"
    / "zkcli.exe"
)

VERIFIER_ANCHOR_FORBIDDEN_KEYS = frozenset(
    {
        "credential",
        "credential_id",
        "credential_digest",
        "credential_signature",
        "context",
        "subject_binding",
        "holder_witness",
        "attribute_handle",
        "private_witness",
        "member_id",
        "group_id",
        "tenant_id",
        "provider_id",
        "client_id",
        "request_ref",
        "request_digest",
        "approval_digest",
        "approval_nonce",
        "holder_secret",
        "holder_blinding",
        "attribute_blinding",
        "identity_blinding",
        "rho_req",
        "rho_tag",
    }
)

# Redirect all CLI invocations to the new binary. The new CLI implements the
# same setup/prove/gate/db commands plus the sanitized anchor-issue command.
base.O2BIN = NEW_BIN
if not FROZEN_LEGACY_BIN.exists():
    raise FileNotFoundError(f"frozen legacy zkcli not found: {FROZEN_LEGACY_BIN}")
base.LEGACY_ZKBIN = FROZEN_LEGACY_BIN
zk_gate.ZKBIN = FROZEN_LEGACY_BIN
base.FORBIDDEN_VERIFIER_SUBSTRINGS = tuple(
    set(base.FORBIDDEN_VERIFIER_SUBSTRINGS)
    | {
        "credential_id",
        "credential_digest",
        "subject_binding",
        "approval_digest",
        "request_ref",
        "member_id",
        "group_id",
        "tenant_id",
        "attrcred:",
    }
)


def anchor_issue(
    case: "base.Case",
    *,
    approval: Any | None = None,
    credential: Mapping[str, Any] | None = None,
    random_path: Path | None = None,
) -> dict[str, Any]:
    approval = approval or case.approval
    credential = credential or case.credential
    context = base.credential_context(case, case.request, approval)
    return base.invoke(
        "anchor-issue-sanitized",
        {
            "approval": approval.as_dict(),
            "credential": dict(credential),
            "context": context,
            "attribute_handle_path": str(case.attribute_handle_path),
            "holder_witness_path": str(case.holder_witness_path),
            "random_path": str(random_path or case.random_path),
            "issued_at": base.NOW,
            "expires_at": base.EXPIRES,
        },
        startup_args=[
            "--anchor-issuer-config",
            str(case.anchor_config_path),
            "--aa-trust-config",
            str(case.aa_trust_path),
            "--anchor-secret",
            str(case.anchor_secret_path),
            "--now",
            str(base.NOW),
        ],
    )


# Patch the base module globals used by its prepare_authorization() helper.
base.anchor_issue = anchor_issue

# Re-export patched base API for the new E2E runner.
from experiments.o2_agent_iam_integration.python.o2_integration import *  # noqa: E402,F401,F403
