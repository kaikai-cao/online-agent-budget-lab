"""Local P3-A admission benchmark (not a security proof)."""

from __future__ import annotations

import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from online_budget.admission_clock import AdmissionClock  # noqa: E402
from online_budget.p252_admission import admit_authorization  # noqa: E402
from online_budget.p252_commitments import P252Commitments  # noqa: E402
from online_budget.p252_credential import CredentialRevocationStore  # noqa: E402
from online_budget.p252_verifier import RustGroth16Verifier  # noqa: E402
from p252_helpers import (  # noqa: E402
    C,
    TESTDATA,
    W,
    cli_path,
    make_credential,
    make_delegation,
    make_registry,
    make_request,
    make_scope,
    public_bytes,
)


def pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[index]


def main() -> None:
    authority = Ed25519PrivateKey.generate()
    parent = Ed25519PrivateKey.generate()
    issuer = Ed25519PrivateKey.generate()
    registry, authority_pin = make_registry(authority, public_bytes(parent))
    scope = make_scope(parent)
    delegation = make_delegation(parent)
    credential, issuer_pin = make_credential(issuer)

    with tempfile.TemporaryDirectory() as directory:
        clock = AdmissionClock(Path(directory) / "clock.db", clock=lambda: W.now)
        revocations = CredentialRevocationStore(Path(directory) / "rev.db")
        verifier = RustGroth16Verifier(cli_path(), TESTDATA / "verification_key.bin")
        kwargs = dict(
            registry_record=registry,
            authority_pins=[authority_pin],
            scope=scope,
            delegation=delegation,
            credential=credential,
            issuer_pins=[issuer_pin],
            revocations=revocations,
            clock=clock,
            verifier=verifier,
        )
        request = make_request()
        for _ in range(3):
            admit_authorization(request, **kwargs)
        admission: list[float] = []
        for _ in range(20):
            started = time.perf_counter()
            admit_authorization(request, **kwargs)
            admission.append((time.perf_counter() - started) * 1000)

        for _ in range(3):
            verifier.verify(request.public_inputs, request.proof)
        proof_verify: list[float] = []
        for _ in range(20):
            started = time.perf_counter()
            verifier.verify(request.public_inputs, request.proof)
            proof_verify.append((time.perf_counter() - started) * 1000)

        commitments = P252Commitments()
        for _ in range(10):
            commitments.parent_scope_commit(W)
        commit: list[float] = []
        for _ in range(1000):
            started = time.perf_counter()
            commitments.parent_scope_commit(W)
            commitments.delegation_commit(W)
            commitments.credential_commit(W)
            commitments.invocation_commit(W)
            commit.append((time.perf_counter() - started) * 1000)

    print(f"admission_p50_ms={statistics.median(admission):.3f}")
    print(f"admission_p95_ms={pct(admission, 0.95):.3f}")
    print(f"verify_cli_p50_ms={statistics.median(proof_verify):.3f}")
    print(f"verify_cli_p95_ms={pct(proof_verify, 0.95):.3f}")
    print(f"commitments_p50_ms={statistics.median(commit):.3f}")
    print(f"commitments_p95_ms={pct(commit, 0.95):.3f}")


if __name__ == "__main__":
    main()
