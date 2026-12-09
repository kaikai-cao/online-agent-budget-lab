"""Static consistency checks for the P2.5.1-C.2-B1.5 contract alignment."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OPENAPI = ROOT / "web" / "spec" / "openapi.yaml"
DATA_MODEL = ROOT / "web" / "spec" / "DATA_MODEL.md"
WIRE_RS = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "src" / "wire.rs"
ENCODING_RS = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "src" / "encoding.rs"
ERRORS_RS = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "src" / "errors.rs"
LIB_RS = ROOT / "experiments" / "p2_5_1_web_proof_adapter" / "src" / "lib.rs"

CANONICAL_U64_REF = "#/components/schemas/CanonicalU64Decimal"
FR_HEX_REF = "#/components/schemas/FrHex64"
PROOF_REF = "#/components/schemas/Base64CompressedProof"

# All historical integer/int64 fields must remain untouched by B1.5.
LEGACY_INTEGER_FIELDS = {
    ("DelegationCreate", "path_depth"): ("integer", None),
    ("DelegationCreate", "max_depth"): ("integer", None),
    ("DelegationCreate", "policy_version"): ("integer", None),
    ("DelegationCreate", "cost_cap"): ("integer", "int64"),
    ("Delegation", "path_depth"): ("integer", None),
    ("Delegation", "remaining_depth"): ("integer", None),
    ("Delegation", "max_depth"): ("integer", None),
    ("Delegation", "policy_version"): ("integer", None),
    ("Delegation", "cost_cap"): ("integer", "int64"),
    ("TaskCreate", "subtask_index"): ("integer", None),
    ("TaskCreate", "requested_cost"): ("integer", "int64"),
    ("Task", "subtask_index"): ("integer", None),
    ("Task", "requested_cost"): ("integer", "int64"),
    ("AuthorizationRequestCreate", "requested_cost"): ("integer", "int64"),
    ("AuthorizationRequest", "policy_version"): ("integer", None),
    ("AuthorizationRequest", "requested_cost"): ("integer", "int64"),
    ("ResourceEdgeRoot", "schema"): ("integer", None),
    ("AllocationRecord", "version"): ("integer", "int64"),
    ("AllocationRecord", "reserved"): ("integer", "int64"),
    ("AllocationRecord", "committed"): ("integer", "int64"),
    ("AllocationRecord", "released"): ("integer", "int64"),
    ("JournalEntry", "seq"): ("integer", "int64"),
}

# PAPER-PC-1A-T3 additive state-machine counters. These are new fields, not
# historical B1.5 integer fields, so they are checked separately.
T3_INTEGER_FIELDS = {
    ("TaskAuthorizationAttempt", "state_version"): ("integer", None),
    ("TaskAuthorizationAttempt", "attempt_no"): ("integer", None),
}


class WebContractAlignmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with OPENAPI.open(encoding="utf-8") as handle:
            cls.openapi = yaml.safe_load(handle)
        cls.schemas = cls.openapi["components"]["schemas"]
        cls.data_model = DATA_MODEL.read_text(encoding="utf-8")
        cls.wire_rs = WIRE_RS.read_text(encoding="utf-8")
        cls.encoding_rs = ENCODING_RS.read_text(encoding="utf-8")
        cls.errors_rs = ERRORS_RS.read_text(encoding="utf-8")
        cls.lib_rs = LIB_RS.read_text(encoding="utf-8")

    def _property(self, schema_name: str, prop: str) -> dict:
        return self.schemas[schema_name]["properties"][prop]

    def test_two_u64_fields_are_strings_and_not_integers(self) -> None:
        canonical = self.schemas["CanonicalU64Decimal"]
        self.assertEqual(canonical.get("type"), "string")
        self.assertEqual(canonical.get("pattern"), r"^(0|[1-9][0-9]*)$")
        self.assertEqual(canonical.get("maxLength"), 20)

        for schema_name, prop in (
            ("O2PublicInputs", "policy_version"),
            ("RAuthPublicInputs", "o2_policy_version"),
        ):
            spec = self._property(schema_name, prop)
            self.assertEqual(spec, {"$ref": CANONICAL_U64_REF})
            self.assertNotIn("type", spec)
            self.assertNotEqual(spec.get("type"), "integer")

    def test_proof_typed_inputs_use_fr_hex64(self) -> None:
        fr_hex = self.schemas["FrHex64"]
        self.assertEqual(fr_hex.get("type"), "string")
        self.assertEqual(fr_hex.get("pattern"), r"^[0-9a-f]{64}$")
        self.assertEqual(fr_hex.get("minLength"), 64)
        self.assertEqual(fr_hex.get("maxLength"), 64)

        expected_fr_fields = {
            "O2PublicInputs": (
                "approval_tag",
                "request_commit",
                "op_digest",
                "nullifier",
            ),
            "RAuthPublicInputs": (
                "root_authorization_commit",
                "terminal_credential_commitment",
                "root_task_commit",
                "subtask_commit",
                "assignment_commit",
                "task_commit",
                "parent_agent_commit",
                "o2_request_commit",
                "o2_op_digest",
                "allocation_state_commit",
                "o2_edge_binding_commit",
                "resource_edge_root_commit",
            ),
            "B318PublicInputs": (
                "expected_allocation_state_commit",
                "expected_o2_request_commit",
                "expected_o2_edge_binding_commit",
            ),
        }
        for schema_name, fields in expected_fr_fields.items():
            for field in fields:
                self.assertEqual(
                    self._property(schema_name, field), {"$ref": FR_HEX_REF}
                )

    def test_fr_hex64_description_matches_encoding_rs(self) -> None:
        for fragment in (
            "text.len() != 64",
            "(b'a'..=b'f')",
            "Fr::from_le_bytes_mod_order",
            "into_bigint().to_bytes_le()",
        ):
            self.assertIn(fragment, self.encoding_rs)

        description = self.schemas["FrHex64"]["description"]
        for fragment in ("64 lowercase hexadecimal", "32 bytes", "little-endian", "0x prefix"):
            self.assertIn(fragment, description)
        self.assertIn("must not be reversed or reordered", description)
        self.assertIn("little-endian", self.data_model)
        self.assertIn("不修改实现", self.data_model)

    def test_proof_bundle_encoding_matches_rust_adapter(self) -> None:
        proof_schema = self.schemas["Base64CompressedProof"]
        self.assertEqual(proof_schema.get("type"), "string")
        description = proof_schema["description"]
        self.assertIn("Standard Base64", description)
        self.assertIn("compressed", description)
        self.assertIn("trailing bytes", description)

        for fragment in (
            "serialize_compressed",
            "deserialize_compressed",
            "cursor.position() as usize != bytes.len()",
            "STANDARD.encode",
        ):
            self.assertIn(fragment, self.encoding_rs)

        request_props = self.schemas["ProofVerifyRequest"]["properties"]
        for field in ("o2_proof", "r_auth_proof", "b318_proof"):
            self.assertEqual(request_props[field], {"$ref": PROOF_REF})

    def test_proof_request_has_no_forbidden_fields(self) -> None:
        request = self.schemas["ProofVerifyRequest"]
        props = request["properties"]
        required = request["required"]
        forbidden = (
            "trusted_resource_edge_root_commitment",
            "vk",
            "verifying_key",
            "vk_bytes",
            "root_record",
            "publisher_registry",
            "publisher_key_registry",
            "actor",
            "now",
            "time",
        )
        for field in forbidden:
            self.assertNotIn(field, props)
            self.assertNotIn(field, required)

        self.assertIn("MUST NOT send a trusted root commitment", request["description"])
        vk_desc = props["vk_set_id"]["description"]
        self.assertIn("server-pinned VK set", vk_desc)
        self.assertIn("cannot supply VK material", vk_desc)
        self.assertIn(
            "not proof of deployed production configuration", vk_desc
        )
        root_desc = props["resource_edge_root_id"]["description"]
        self.assertIn("not a commitment value", root_desc)
        self.assertIn("not proof of deployed production configuration", root_desc)
        self.assertIn("不声称生产级 VK Set", self.data_model)

        start = self.wire_rs.index("pub struct ProofVerifyWireRequest")
        end = self.wire_rs.index("\n}", start)
        rust_struct = self.wire_rs[start:end]
        for field in forbidden:
            self.assertIsNone(
                re.search(r"\b" + re.escape(field) + r"\b", rust_struct)
            )
        self.assertIn("#[serde(deny_unknown_fields)]", self.wire_rs)

    def test_failure_code_records_current_adapter_only(self) -> None:
        for fragment in (
            'format!("Wire({error:?})")',
            'format!("RootTrust({error:?})")',
            'format!("ProofVerification({error:?})")',
        ):
            self.assertIn(fragment, self.errors_rs)

        description = self._property("ProofBundle", "failure_code")["description"]
        all_prefixes = (
            "Wire(...)",
            "UnknownVkSet(...)",
            "RootTrust(...)",
            "ProofVerification(...)",
            "DuplicateVkSet(...)",
        )
        for prefix in all_prefixes:
            self.assertIn(prefix, description)
        self.assertIn("not a frozen public C.0 error-code enum", description)
        self.assertIn("Web-1B2 must define HTTP status mapping", description)
        self.assertNotIn("enum:", description)
        self.assertIn("不是已经冻结的 C.0 公共 API 错误码枚举", self.data_model)

        # The stale three-only classification and the old ThreeProofVerificationError
        # mapping must no longer be stated in DATA_MODEL.
        self.assertNotIn("三类适配层前缀", self.data_model)
        self.assertNotIn("`ThreeProofVerificationError` 映射", self.data_model)
        self.assertIn("全部五类前缀", self.data_model)

    def test_failure_code_mapping_covers_every_adapter_error_branch(self) -> None:
        """Read lib.rs directly so the contract cannot drift behind errors.rs."""
        start = self.lib_rs.index("impl AdapterError {")
        end = self.lib_rs.index("pub fn is_root_trust_failure", start)
        impl = self.lib_rs[start:end]

        branches = (
            'Self::Wire(error) => wire_failure_code(error)',
            'Self::Trust(error) => errors::trust_failure_code(error)',
            'Self::ProofVerification(error) => proof_failure_code(error)',
            'Self::UnknownVkSet(id) => format!("UnknownVkSet({id})")',
            'Self::DuplicateVkSet(id) => format!("DuplicateVkSet({id})")',
        )
        for branch in branches:
            self.assertIn(branch, impl)

        # UnknownVkSet is produced on the request path by registry lookup;
        # DuplicateVkSet is produced only while initializing the registry.
        self.assertIn(
            '.ok_or_else(|| AdapterError::UnknownVkSet(id.to_string()))',
            self.lib_rs,
        )
        self.assertIn(
            'return Err(AdapterError::DuplicateVkSet(set.id));',
            self.lib_rs,
        )

        # DATA_MODEL and OpenAPI must distinguish request-validation errors from
        # the server-side registry initialization error.
        self.assertIn("请求验证期错误", self.data_model)
        self.assertIn("服务端 Registry 初始化错误", self.data_model)
        description = self._property("ProofBundle", "failure_code")["description"]
        self.assertIn("request-validation errors", description)
        self.assertIn("server-side VK registry initialization error", description)
        self.assertIn("not a request-triggerable failure", description)

    def test_legacy_integer_fields_are_unchanged(self) -> None:
        actual = {
            (schema_name, prop)
            for schema_name, schema in self.schemas.items()
            for prop, spec in schema.get("properties", {}).items()
            if isinstance(spec, dict) and spec.get("type") == "integer"
        }
        self.assertEqual(actual, set(LEGACY_INTEGER_FIELDS) | set(T3_INTEGER_FIELDS))
        for fields in (LEGACY_INTEGER_FIELDS, T3_INTEGER_FIELDS):
            for (schema_name, prop), (expected_type, expected_format) in fields.items():
                spec = self._property(schema_name, prop)
                self.assertEqual(spec.get("type"), expected_type)
                self.assertEqual(spec.get("format"), expected_format)

    def test_resource_edge_root_u64_fields_remain_canonical(self) -> None:
        for field in ("mapping_version", "map_epoch", "ledger_state_version"):
            spec = self._property("ResourceEdgeRoot", field)
            self.assertEqual(spec.get("type"), "string")
            self.assertEqual(spec.get("pattern"), r"^(0|[1-9][0-9]*)$")
            self.assertEqual(spec.get("maxLength"), 20)

    def test_scope_limitations_are_documented(self) -> None:
        self.assertIn("尚未完成全 API u64 统一", self.data_model)
        self.assertIn("不能仅凭 `integer` / `int64` 类型", self.data_model)
        self.assertIn("O2PublicInputs.policy_version", self.data_model)
        self.assertIn("RAuthPublicInputs.o2_policy_version", self.data_model)

    def test_proof_verify_outcome_schema_is_minimal(self) -> None:
        schema = self.schemas["ProofVerifyOutcome"]
        self.assertEqual(
            set(schema["required"]),
            {"request_id", "authorization_request_id", "outcome"},
        )
        self.assertEqual(
            set(schema["properties"]),
            {"request_id", "authorization_request_id", "outcome"},
        )
        self.assertIs(schema.get("additionalProperties"), False)
        self.assertEqual(schema["properties"]["request_id"]["format"], "uuid")
        self.assertEqual(
            schema["properties"]["authorization_request_id"]["format"], "uuid"
        )
        self.assertEqual(
            schema["properties"]["outcome"]["enum"],
            ["VALID", "PROOF_INVALID", "ROOT_UNTRUSTED"],
        )

        for forbidden in (
            "proof_id",
            "checks",
            "status",
            "failure_code",
            "trusted_resource_edge_root_commitment",
        ):
            self.assertNotIn(forbidden, schema["properties"])
            self.assertNotIn(forbidden, schema["required"])

        description = schema["description"]
        self.assertIn("not a persisted ProofBundle", description)
        self.assertIn("HTTP 200 only means the request was processed", description)
        self.assertIn("MUST NOT be represented as PROOF_INVALID", description)
        self.assertIn("## 7A. ProofVerifyOutcome", self.data_model)
        self.assertIn("不得编码为 `PROOF_INVALID`", self.data_model)

    def test_proofs_verify_http_status_mapping_is_frozen(self) -> None:
        responses = self.openapi["paths"]["/proofs/verify"]["post"]["responses"]
        self.assertEqual(
            set(responses), {"200", "400", "401", "422", "500", "504"}
        )
        self.assertEqual(
            responses["200"]["content"]["application/json"]["schema"],
            {"$ref": "#/components/schemas/ProofVerifyOutcome"},
        )
        self.assertEqual(
            responses["400"],
            {"$ref": "#/components/responses/MalformedRequest"},
        )
        self.assertEqual(
            responses["401"],
            {"$ref": "#/components/responses/UnauthorizedProofRequest"},
        )
        self.assertEqual(
            responses["422"],
            {"$ref": "#/components/responses/UnknownVkSet"},
        )
        self.assertEqual(
            responses["500"],
            {"$ref": "#/components/responses/ProofRuntimeFailure"},
        )
        self.assertEqual(
            responses["504"],
            {"$ref": "#/components/responses/ProofRuntimeTimeout"},
        )

        components = self.openapi["components"]["responses"]
        self.assertIn("MALFORMED_REQUEST", components["MalformedRequest"]["description"])
        self.assertIn("UNAUTHORIZED", components["UnauthorizedProofRequest"]["description"])
        self.assertIn("UNKNOWN_VK_SET", components["UnknownVkSet"]["description"])
        self.assertIn("not 422", components["UnknownVkSet"]["description"])
        self.assertIn(
            "PROOF_RUNTIME_FAILURE", components["ProofRuntimeFailure"]["description"]
        )
        self.assertIn(
            "not a verification conclusion",
            components["ProofRuntimeFailure"]["description"],
        )
        self.assertIn(
            "PROOF_RUNTIME_TIMEOUT", components["ProofRuntimeTimeout"]["description"]
        )
        self.assertIn(
            "not a verification conclusion",
            components["ProofRuntimeTimeout"]["description"],
        )
        self.assertIn("PROOF_RUNTIME_FAILURE", self.data_model)
        self.assertIn("PROOF_RUNTIME_TIMEOUT", self.data_model)

    def test_full_verification_result_entities_are_preserved(self) -> None:
        for schema_name in (
            "ProofBundle",
            "VerificationResult",
            "VerificationStatus",
            "OverallVerificationStatus",
        ):
            self.assertIn(schema_name, self.schemas)

        checks = self.schemas["VerificationStatus"]
        self.assertEqual(
            set(checks["required"]),
            {
                "proof_valid",
                "cross_proof_anchors_valid",
                "trusted_root_matched",
                "ledger_state_fresh",
                "allocation_cas_committed",
                "executor_authorized",
                "journal_intent_recorded",
                "journal_result_recorded",
            },
        )
        get_proof_responses = self.openapi["paths"]["/proofs/{id}"]["get"]["responses"]
        self.assertEqual(
            get_proof_responses["200"]["content"]["application/json"]["schema"],
            {"$ref": "#/components/schemas/ProofBundle"},
        )
        self.assertIn("## 7. ProofBundle", self.data_model)
        self.assertIn("VerificationResult", self.data_model)

    def test_internal_debug_strings_are_not_exposed_by_outcome(self) -> None:
        schema_text = yaml.safe_dump(
            self.schemas["ProofVerifyOutcome"], allow_unicode=True, sort_keys=False
        )
        for debug_prefix in ("Wire(", "RootTrust(", "ProofVerification(", "DuplicateVkSet("):
            self.assertNotIn(debug_prefix, schema_text)
        error_code_desc = self.schemas["Error"]["properties"]["code"]["description"]
        self.assertIn("Internal Rust Debug", error_code_desc)
        self.assertIn("never exposed", error_code_desc)
        request_props = self.schemas["ProofVerifyRequest"]["properties"]
        self.assertNotIn("request_id", request_props)
        self.assertIn("不进入密码学请求 JSON", self.data_model)


if __name__ == "__main__":
    unittest.main()
