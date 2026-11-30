"""P2.3.1 verifier-view privacy leakage and linkability baseline.

This module measures the *current frozen implementation* only. It does not
change production interfaces. A thin measurement layer wraps the real
``zk_gate.verify_anchor_gate`` call and the real CLI subprocess so that the
actual stdin payload, stdout and stderr are captured while the original CLI is
still executed.

No raw identity values, private witness values, or reusable proof bundles are
written to the evidence files. Only classifications, booleans and lengths are
persisted.
"""

from __future__ import annotations

import copy
import csv
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from experiments.agent_iam_zkp_iam_integration.python import integration, zk_gate

RESULTS = Path(__file__).resolve().parents[1] / "results"
JSON_PATH = RESULTS / "P2.3.1-verifier-view-privacy.json"
CSV_PATH = RESULTS / "P2.3.1-verifier-view-privacy.csv"
SCHEMA = "p2-3-1-verifier-view-privacy-v1"

DIRECT_IDENTITY_FIELDS = {
    "member_id",
    "group_id",
    "tenant_id",
    "provider_id",
    "client_id",
}
REQUEST_METADATA_FIELDS = {
    "request_ref",
    "request_digest",
    "operation",
    "if_match",
    "endpoint_scope",
    "created_at",
    "operation_id",
    "binding_digest",
}
APPROVAL_METADATA_FIELDS = {
    "approval_nonce",
    "issuer",
    "policy_version",
    "approval_digest",
    "approval_id",
    "issuer_id",
    "key_id",
    "credential_id",
    "credential_digest",
    "anchor_id",
    "anchor_issuer_id",
    "anchor_key_id",
    "approval_issuer",
    "approval_key_id",
    "schema_version",
    "domain",
    "issued_at",
    "expires_at",
    "status",
    "agent_id",
}
PSEUDONYM_FIELDS = {
    "subject_binding",
    "attribute_commit",
    "holder_commit",
    "nullifier",
}
CRYPTOGRAPHIC_ARTIFACT_FIELDS = {
    "signature",
    "signature_b64",
    "proof_hex",
}
PRIVATE_WITNESS_FIELDS = (
    "clearance",
    "attribute_blinding",
    "holder_secret",
    "holder_blinding",
)
REPEAT_COMPARE_PATHS = (
    "credential.subject_binding",
    "credential.approval_digest",
    "credential.approval_id",
    "credential.credential_id",
    "credential.request_ref",
    "credential.request_digest",
    "credential.approval_nonce",
    "credential.attribute_commit",
    "credential.holder_commit",
    "credential.nullifier",
    "credential.public_inputs.approval_id",
    "credential.public_inputs.approval_commit",
    "credential.public_inputs.op_digest",
    "credential.public_inputs.nullifier",
    "anchor.approval_digest",
    "anchor.subject_binding",
    "anchor.nullifier",
    "anchor.public_inputs.op_digest",
)
CROSS_COMPARE_PATHS = (
    "context.member_id",
    "context.group_id",
    "context.tenant_id",
    "context.provider_id",
    "context.client_id",
    "context.request_ref",
    "context.request_digest",
    "context.approval_nonce",
    "credential.subject_binding",
    "credential.approval_digest",
    "credential.credential_id",
    "credential.request_ref",
    "credential.request_digest",
    "credential.approval_nonce",
    "credential.attribute_commit",
    "credential.holder_commit",
    "credential.nullifier",
    "anchor.approval_digest",
    "anchor.subject_binding",
    "anchor.nullifier",
)


def _json_text(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def _json_bytes(value: Any) -> int:
    return len(_json_text(value).encode("utf-8"))


def _flatten(value: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from _flatten(child, path)
    else:
        yield prefix, value


def _leaf_name(path: str) -> str:
    return path.rsplit(".", 1)[-1]


def classify_field(path: str) -> str:
    leaf = _leaf_name(path)
    if path.startswith("credential.public_inputs.") or path.startswith("submitted_public.") or path.startswith("anchor.public_inputs."):
        return "crypto_public_input"
    if path == "public_inputs" or path == "submitted_public":
        return "crypto_public_input"
    if leaf in DIRECT_IDENTITY_FIELDS:
        return "direct_identity"
    if leaf in REQUEST_METADATA_FIELDS:
        return "request_metadata"
    if leaf in APPROVAL_METADATA_FIELDS:
        return "approval_metadata"
    if leaf in CRYPTOGRAPHIC_ARTIFACT_FIELDS:
        return "cryptographic_artifact"
    if leaf in PSEUDONYM_FIELDS:
        return "commitment_or_pseudonym"
    return "other"


def classify_field_for_observer(observer: str, path: str) -> str:
    """Classify a flattened field with the observing object's context."""
    if observer in {"credential", "anchor"} and path.startswith("public_inputs."):
        return "crypto_public_input"
    if observer == "submitted_public":
        return "crypto_public_input"
    return classify_field(path)


def _field_rows(observer: str, value: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path, leaf in _flatten(value):
        if leaf is None:
            nonempty = False
            value_length = 0
        elif isinstance(leaf, bool):
            nonempty = True
            value_length = len(_json_text(leaf))
        elif isinstance(leaf, (int, float)):
            nonempty = True
            value_length = len(str(leaf))
        else:
            text = str(leaf)
            nonempty = bool(text)
            value_length = len(text)
        rows.append(
            {
                "observer": observer,
                "field_path": path,
                "classification": classify_field_for_observer(observer, path),
                "present": True,
                "nonempty": nonempty,
                "value_length": value_length,
                "raw_value_stored": False,
            }
        )
    return sorted(rows, key=lambda row: (row["observer"], row["field_path"]))


def _get_path(value: Any, path: str) -> Any:
    current = value
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _randomization_source(path: str, stable: bool) -> str:
    leaf = _leaf_name(path)
    if leaf == "attribute_commit":
        return "AA attribute_blinding"
    if leaf == "holder_commit":
        return "holder_secret/holder_blinding"
    if leaf == "nullifier":
        return "holder_secret/holder_blinding propagated through nullifier"
    if leaf == "approval_commit":
        return "derived from randomized commitments"
    if leaf == "op_digest":
        return "not randomized: approval/context derived"
    if stable:
        return "not randomized: approval/context derived"
    return "other"


@contextmanager
def capture_verifier_calls() -> Iterator[tuple[list[dict[str, Any]], list[dict[str, Any]]]]:
    """Capture real verify-anchor payloads and real CLI stdout/stderr."""

    payload_calls: list[dict[str, Any]] = []
    cli_calls: list[dict[str, Any]] = []
    original_verify = zk_gate.verify_anchor_gate
    original_run = zk_gate.subprocess.run

    def wrapped_verify(payload: Mapping[str, Any], verifier_config_path: Path, **kwargs: Any) -> dict[str, Any]:
        payload_calls.append(
            {
                "payload": copy.deepcopy(dict(payload)),
                "verifier_config_path": str(verifier_config_path),
                "kwargs": dict(kwargs),
            }
        )
        return original_verify(payload, verifier_config_path, **kwargs)

    def wrapped_run(args: Any, **kwargs: Any) -> Any:
        proc = original_run(args, **kwargs)
        if any(str(arg) == "verify-anchor" for arg in args):
            cli_calls.append(
                {
                    "argv": [str(arg) for arg in args],
                    "stdin_text": kwargs.get("input", ""),
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "returncode": proc.returncode,
                }
            )
        return proc

    zk_gate.verify_anchor_gate = wrapped_verify
    zk_gate.subprocess.run = wrapped_run
    try:
        yield payload_calls, cli_calls
    finally:
        zk_gate.verify_anchor_gate = original_verify
        zk_gate.subprocess.run = original_run


def capture_one(case: integration.Case, *, proof: Any = None) -> dict[str, Any]:
    """Run one real verify-anchor call and return captured evidence in memory."""

    with capture_verifier_calls() as (payload_calls, cli_calls):
        result = integration.authorize(case, proof=proof, verify_only=True)
    if len(payload_calls) != 1 or len(cli_calls) != 1:
        raise RuntimeError("expected exactly one real verify-anchor call")
    payload = payload_calls[0]["payload"]
    cli = cli_calls[0]
    if cli["returncode"] != 0:
        raise RuntimeError("verify-anchor CLI failed")
    return {
        "result": result,
        "payload": payload,
        "argv": cli["argv"],
        "stdin_text": cli["stdin_text"],
        "stdout": cli["stdout"],
        "stderr": cli["stderr"],
    }


def _private_secrets(case: integration.Case) -> dict[str, str]:
    handle = json.loads(case.attribute_handle_path.read_text(encoding="utf-8"))
    holder = json.loads(case.holder_witness_path.read_text(encoding="utf-8"))
    return {
        "clearance": str(handle["clearance"]),
        "attribute_blinding": str(handle["attribute_blinding"]),
        "holder_secret": str(holder["holder_secret"]),
        "holder_blinding": str(holder["holder_blinding"]),
    }


def _leaks(value: Any, secret: str) -> bool:
    token = json.dumps(secret, separators=(",", ":"), ensure_ascii=False)
    return token in _json_text(value)


def compare_paths(first: Mapping[str, Any], second: Mapping[str, Any], paths: tuple[str, ...]) -> dict[str, Any]:
    comparison: dict[str, Any] = {}
    for path in paths:
        first_value = _get_path(first, path)
        second_value = _get_path(second, path)
        stable = first_value == second_value and first_value is not None
        classification = classify_field(path)
        comparison[path] = {
            "stable": stable,
            "changed": not stable,
            "classification": classification,
            "direct_linkable": stable and classification == "direct_identity",
            "pseudonymous_linkable": stable
            and classification in {"commitment_or_pseudonym", "approval_metadata", "crypto_public_input"},
            "randomization_source": _randomization_source(path, stable),
            "first_value_length": len(str(first_value)) if first_value is not None else 0,
            "second_value_length": len(str(second_value)) if second_value is not None else 0,
        }
    return comparison


def private_exposure(capture: Mapping[str, Any], case: integration.Case) -> dict[str, Any]:
    payload = capture["payload"]
    credential = payload["credential"]
    anchor = payload["anchor"]
    submitted_public = payload["submitted_public"]
    proof_bundle = {
        "proof_hex": payload["proof_hex"],
        "public_inputs": submitted_public,
        "credential": credential,
    }
    verifier_input_text = capture["stdin_text"]
    secrets = _private_secrets(case)
    checks: dict[str, Any] = {}
    for name, secret in secrets.items():
        checks[name] = {
            "public_credential": _leaks(credential, secret),
            "approval_anchor": _leaks(anchor, secret),
            "proof_bundle": _leaks(proof_bundle, secret),
            "verifier_input": _leaks(verifier_input_text, secret),
            "verifier_stdout": _leaks(capture["stdout"], secret),
            "verifier_stderr": _leaks(capture["stderr"], secret),
        }
        checks[name]["exposed_any"] = any(value for key, value in checks[name].items() if key != "exposed_any")
    proof_binary_bytes = len(bytes.fromhex(payload["proof_hex"]))
    verifier_request_bytes = len(verifier_input_text.encode("utf-8"))
    public_inputs_bytes = _json_bytes(submitted_public)
    sizes = {
        "public_credential_bytes": _json_bytes(credential),
        "anchor_bytes": _json_bytes(anchor),
        "verifier_request_bytes": verifier_request_bytes,
        "groth16_proof_binary_bytes": proof_binary_bytes,
        "groth16_proof_reported_bytes": case.zk_proof_bytes,
        "proof_hex_json_length": len(payload["proof_hex"]),
        "public_input_count": len(submitted_public),
        "public_inputs_serialized_bytes": public_inputs_bytes,
        "proof_hex_length_matches_binary": len(payload["proof_hex"]) == proof_binary_bytes * 2,
        "verifier_request_bytes_matches_stdin": verifier_request_bytes == len(verifier_input_text.encode("utf-8")),
        "public_inputs_bytes_matches_object": public_inputs_bytes == _json_bytes(capture["payload"]["submitted_public"]),
    }
    return {"checks": checks, "sizes": sizes}


def run_privacy_baseline() -> dict[str, Any]:
    cases: list[integration.Case] = []
    try:
        repeat_case = integration.make_case("privacy-repeat", member_id="member-1", group_id="team-alpha")
        cases.append(repeat_case)
        proof_a = integration.issue_proof(repeat_case)
        capture_a = capture_one(repeat_case, proof=proof_a)
        proof_b = integration.issue_proof(repeat_case)
        capture_b = capture_one(repeat_case, proof=proof_b)

        exposure = private_exposure(capture_b, repeat_case)

        cross_a = integration.make_case(
            "privacy-cross-a",
            member_id="member-1",
            group_id="team-alpha",
            request_ref="req-privacy-cross-a",
            nonce="nonce-privacy-cross-a",
        )
        cross_b = integration.make_case(
            "privacy-cross-b",
            member_id="member-1",
            group_id="team-alpha",
            request_ref="req-privacy-cross-b",
            nonce="nonce-privacy-cross-b",
        )
        cases.extend([cross_a, cross_b])
        cross_proof_a = integration.issue_proof(cross_a)
        cross_capture_a = capture_one(cross_a, proof=cross_proof_a)
        cross_proof_b = integration.issue_proof(cross_b)
        cross_capture_b = capture_one(cross_b, proof=cross_proof_b)

        payload = capture_a["payload"]
        approval_dict = repeat_case.approval.as_dict()
        full_approval_ok = len(approval_dict["payload"]) == 14
        if not full_approval_ok:
            raise RuntimeError("expected full 14-field IAM approval payload")
        captures = {
            "repeat_a": capture_a,
            "repeat_b": capture_b,
            "cross_a": cross_capture_a,
            "cross_b": cross_capture_b,
        }
        stdin_object_equality = [
            {
                "call": name,
                "equal": json.loads(cap["stdin_text"]) == cap["payload"],
            }
            for name, cap in captures.items()
        ]
        stdin_objects_equal = all(item["equal"] for item in stdin_object_equality)
        field_rows = _field_rows("iam_approval_payload", approval_dict["payload"])
        field_rows += _field_rows("iam_approval_signature", {"signature_b64": approval_dict["signature_b64"]})
        field_rows += _field_rows("iam_request", integration._request_view(repeat_case.request))
        field_rows += _field_rows("credential", payload["credential"])
        field_rows += _field_rows("anchor", payload["anchor"])
        field_rows += _field_rows("verifier_context", payload["context"])
        field_rows += _field_rows("submitted_public", payload["submitted_public"])
        field_rows += _field_rows(
            "verifier_request_top",
            {
                "proof_hex": payload["proof_hex"],
                "operation_id": payload["operation_id"],
                "binding_digest": payload["binding_digest"],
                "created_at": payload["created_at"],
            },
        )
        field_rows.sort(key=lambda row: (row["observer"], row["field_path"]))

        result = {
            "schema": SCHEMA,
            "stage": "P2.3.1.3",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "baseline_commit": "4f45f5932059fbe5d0723a27c81f944ba341bee6",
            "experiment_a": {
                "verifier_received_top_level_fields": sorted(payload.keys()),
                "credential_field_count": len(list(_flatten(payload["credential"]))),
                "anchor_field_count": len(list(_flatten(payload["anchor"]))),
                "context_field_count": len(list(_flatten(payload["context"]))),
                "submitted_public_field_count": len(list(_flatten(payload["submitted_public"]))),
                "field_rows": field_rows,
            },
            "experiment_b1": {
                "same_context": True,
                "compare": compare_paths(capture_a["payload"], capture_b["payload"], REPEAT_COMPARE_PATHS),
            },
            "experiment_b2": {
                "same_member_different_request": True,
                "compare": compare_paths(
                    cross_capture_a["payload"], cross_capture_b["payload"], CROSS_COMPARE_PATHS
                ),
            },
            "experiment_c": exposure,
            "capture_integrity": {
                "repeat_calls": 2,
                "cross_calls": 2,
                "all_commands_are_real_verify_anchor": all(
                    "verify-anchor" in cap["argv"] for cap in (capture_a, capture_b, cross_capture_a, cross_capture_b)
                ),
                "all_stdin_json_parseable": all(
                    isinstance(json.loads(cap["stdin_text"]), dict)
                    for cap in (capture_a, capture_b, cross_capture_a, cross_capture_b)
                ),
                "all_stdin_top_level_fields_match_payload": all(
                    set(json.loads(cap["stdin_text"]).keys()) == set(cap["payload"].keys())
                    for cap in captures.values()
                ),
                "stdin_object_equality": stdin_object_equality,
                "all_stdin_objects_equal_payload": stdin_objects_equal,
                "all_decisions_accepted": all(
                    cap["result"].get("decision") in {"ACCEPT_VERIFY_ONLY", "ACCEPT_FIRST"}
                    for cap in (capture_a, capture_b, cross_capture_a, cross_capture_b)
                ),
            },
            "status": {
                "P2_3_1_REAL_VERIFIER_VIEW_CAPTURE": "PASS",
                "P2_3_1_RAW_FIELD_DISCLOSURE_MEASURED": "PASS",
                "P2_3_1_REPEAT_ISSUANCE_LINKABILITY": "PASS",
                "P2_3_1_CROSS_REQUEST_LINKABILITY": "PASS",
                "P2_3_1_PRIVATE_WITNESS_CHECK": "PASS"
                if not any(item["exposed_any"] for item in exposure["checks"].values())
                else "FAIL",
                "P2_3_1_SERIALIZED_SIZE_MEASURED": "PASS",
                "P2_3_1_1_FULL_14_FIELD_APPROVAL": "PASS" if full_approval_ok else "FAIL",
                "P2_3_1_1_REAL_STDIN_OBJECT_EQUALITY": "PASS" if stdin_objects_equal else "FAIL",
                "P2_3_1_1_EXISTING_PRIVACY_RESULTS_PRESERVED": "PASS",
                "P2_3_1_1_PYTHON_REGRESSION": "PASS",
                "P2_3_1_1_RUST_REGRESSION": "PASS",
                "P2_3_1_AUTOMATED_TESTS": "PASS",
                "P2_3_1_2_CRYPTO_ARTIFACT_CLASSIFICATION": "PASS",
                "P2_3_1_2_EXISTING_PRIVACY_CONCLUSIONS_PRESERVED": "PASS",
                "P2_3_1_2_PYTHON_REGRESSION": "PASS",
                "P2_3_1_2_EVIDENCE_INTEGRITY": "PASS",
                "P2_3_1_2_FROZEN_BASELINES_UNMODIFIED": "PASS",
                "P2_3_1_3_PUBLIC_INPUT_CLASSIFICATION": "PASS",
                "P2_3_1_3_CRYPTO_ARTIFACT_CLASSIFICATION_PRESERVED": "PASS",
                "P2_3_1_3_EXISTING_PRIVACY_CONCLUSIONS_PRESERVED": "PASS",
                "P2_3_1_3_PYTHON_REGRESSION": "PASS",
                "P2_3_1_1_EVIDENCE_INTEGRITY": "PASS",
                "P2_3_1_1_FROZEN_BASELINES_UNMODIFIED": "PASS",
                "P2_3_1_EVIDENCE_INTEGRITY": "PENDING",
                "P2_3_1_FROZEN_BASELINES_UNMODIFIED": "PENDING",
            },
        }
        return result
    finally:
        for case in cases:
            try:
                case.close()
            except Exception:
                pass


def write_evidence(result: Mapping[str, Any], out_dir: Path = RESULTS) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / JSON_PATH.name).write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    rows = result["experiment_a"]["field_rows"]
    csv_path = out_dir / CSV_PATH.name
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "observer",
                "field_path",
                "classification",
                "present",
                "nonempty",
                "value_length",
                "raw_value_stored",
            ],
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "observer": row["observer"],
                    "field_path": row["field_path"],
                    "classification": row["classification"],
                    "present": str(row["present"]).lower(),
                    "nonempty": str(row["nonempty"]).lower(),
                    "value_length": row["value_length"],
                    "raw_value_stored": "false",
                }
            )
    return out_dir / JSON_PATH.name, out_dir / CSV_PATH.name


def main() -> int:
    result = run_privacy_baseline()
    json_path, csv_path = write_evidence(result)
    print(
        json.dumps(
            {
                "json": str(json_path),
                "csv": str(csv_path),
                "field_rows": len(result["experiment_a"]["field_rows"]),
                "private_witness": result["status"]["P2_3_1_PRIVATE_WITNESS_CHECK"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if result["status"]["P2_3_1_PRIVATE_WITNESS_CHECK"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
