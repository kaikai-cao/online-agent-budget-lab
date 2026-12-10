"""JSON/subprocess bridge to the P3-A Rust Groth16 verifier."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Sequence


class ProofVerifierError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class RustGroth16Verifier:
    def __init__(
        self,
        cli_path: str | Path,
        verification_key_path: str | Path,
        *,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.cli_path = Path(cli_path)
        self.verification_key_path = Path(verification_key_path)
        self.timeout_seconds = timeout_seconds

    def verify(self, public_inputs: Sequence[int], proof: bytes) -> bool:
        if not self.cli_path.is_file():
            raise ProofVerifierError("VERIFIER_MISSING", "Rust verifier CLI does not exist")
        if not self.verification_key_path.is_file():
            raise ProofVerifierError("VK_MISSING", "verification key does not exist")
        vk_b64 = base64.b64encode(self.verification_key_path.read_bytes()).decode("ascii")
        proof_b64 = base64.b64encode(proof).decode("ascii")
        request = {
            "vk_b64": vk_b64,
            "proof_b64": proof_b64,
            "public_inputs": [str(int(value)) for value in public_inputs],
        }
        try:
            result = subprocess.run(
                [str(self.cli_path), "verify-stdin"],
                input=json.dumps(request).encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProofVerifierError("VERIFIER_EXEC_FAILED", "Rust verifier execution failed") from exc
        if result.returncode != 0:
            raise ProofVerifierError("PROOF_REJECTED", "Rust verifier rejected the proof")
        try:
            response = json.loads(result.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProofVerifierError("VERIFIER_BAD_RESPONSE", "Rust verifier returned invalid JSON") from exc
        if response != {"verified": True}:
            raise ProofVerifierError("VERIFIER_BAD_RESPONSE", "Rust verifier response is not verified=true")
        return True
